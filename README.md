# AgentReceipt

**Budget-capped agent payments on Stellar, cryptographically bound to the work they pay for.**

Built for Stellar Hacks: Full Orbit. Runs on Stellar **testnet** (no real funds).

![Web verifier: VERIFIED, then TAMPERED after editing one character](docs/assets/web-verifier.png)

**Defense in depth, two layers.** Layer 1 (audit + work integrity): an
owner-signed policy plus a MEMO_HASH payment bound to the exact work —
anyone can verify who paid what, for which result, under which cap.
Layer 2 (hard enforcement): a Soroban vault contract holds the funds and
itself rejects over-cap, non-allowlisted, or replayed payments, while the
owner can withdraw unspent funds. Same caps, same work hash, both layers.

- **Live web verifier:** open [`docs/index.html`](docs/index.html) (or serve the
  repo with GitHub Pages) — click *Load demo receipt*, see ✅ VERIFIED against
  live Horizon data, edit one character of the result, watch it flip to
  ❌ TAMPERED in real time. No install.
- **One-command demo:** `./run.sh` — signed policy, capped payment, independent
  verification, and five attack tests (tamper, forged cap, replay,
  non-allowlisted recipient, over-budget), all rejected.
- **Testnet proof:** tx
  [`f8731274733696d50614c600571a7695e21b42a32e0a9c5d60103dc97d87fee0`](https://stellar.expert/explorer/testnet/tx/f8731274733696d50614c600571a7695e21b42a32e0a9c5d60103dc97d87fee0)
  — 1.5 XLM, memo-hash `eb8173d3…8c6c0` = SHA-256 of the canonical work payload.
- **Soroban spending-cap contract (on-chain enforcement):**
  [`CBBG6UCQEBL3GLWBRUCFJTCSGT2FCKNGOVMH5J6GIVQROPM5NZP6GVSM`](https://stellar.expert/explorer/testnet/contract/CBBG6UCQEBL3GLWBRUCFJTCSGT2FCKNGOVMH5J6GIVQROPM5NZP6GVSM)
  — agent paid 1.5 XLM through it in tx
  [`179a5d24…0a5e`](https://stellar.expert/explorer/testnet/tx/179a5d24a45ee8ec5659d41e976c3442ed82c4de992c8e149dcdab1d42d10a5e);
  a 10 XLM attempt was rejected on-chain (`ExceedsPerTxCap`), replaying
  the same work hash was rejected (`WorkHashAlreadyUsed`), and the owner
  withdrew the unspent 8.5 XLM. See [`contract/README.md`](contract/README.md).

## The problem

AI agents increasingly pay for work — inference sessions, research tasks, API
calls — but the payment, the result, and the owner's budget limit live in
separate places. After the fact, nobody can audit *who paid what, to whom,
for which exact result, and whether it was within budget*. A payment receipt
that doesn't reference the work proves nothing; a result without a payment
reference can be swapped; a cap recorded in an unsigned file can be forged.

## Why Stellar

Payments settle in ~5 seconds for a fraction of a cent. The native
memo-hash field is exactly 32 bytes, so a full SHA-256 fits — no
truncation, no off-chain reference scheme. Horizon gives anyone a public
verification path. Soroban enforces the same caps on-chain.

## How it works

```mermaid
flowchart LR
    O[Owner] -->|signs Ed25519 policy:<br/>per-tx + daily cap, allowlist,<br/>policy_id + valid_until| P[policy.json]
    O -->|funds| VAULT[Soroban vault<br/>Layer 2: hard enforcement]
    A[Agent finishes task] --> H[Canonical-JSON payload<br/>agent, task_id, recipient, amount,<br/>cap, timestamp, prompt, result]
    H -->|SHA-256 work_hash| PAY{Payment path}
    P -->|Layer 1: enforced<br/>before signing| PAY
    PAY -->|classic: payment + MEMO_HASH| TX[(Stellar testnet tx)]
    PAY -->|vault: authorize_and_pay<br/>cap + allowlist + replay check| VAULT
    VAULT -->|transfer + Spend event<br/>with work_hash| TX
    O -->|withdraw unspent| VAULT
    TX --> V[Independent verifier<br/>Python CLI or web page]
    R[Receipt bundle JSON<br/>work + signed policy + tx hash] --> V
    V --> OK{VERIFIED / REJECTED}
```

1. **Owner signs a spending policy** (`policy.json`, see
   `policy.example.json`): per-transaction cap, cumulative daily cap,
   recipient allowlist, optional per-task cap overrides — signed with the
   owner's Ed25519 key over canonical JSON. A forged or edited cap breaks
   the signature.
2. **Agent finishes a task.** The work payload — version, agent, task_id,
   recipient, amount, cap, timestamp, prompt, result — is encoded as
   canonical JSON (sorted keys, tight separators) and SHA-256 hashed.
   Binding every field kills delimiter collisions (shifting text between
   prompt and result) and makes the receipt non-transferable to another
   task, recipient or amount.
3. **Policy is enforced before signing:** signature valid, recipient
   allowlisted, amount within per-tx cap, cumulative daily total within
   cap, task_id never paid before (replay rejected). Then the payment is
   sent with the hash as memo-hash.
4. **Anyone verifies independently** — Python CLI or the static web page.
   Checks: hash matches work, owner signature valid (pin the owner key
   out-of-band with `--owner`), cap matches the signed policy, recipient
   allowlisted, task_id unique, daily total within cap, on-chain memo-hash
   and payment match via Horizon. Change one byte, forge a cap, swap the
   owner, or replay a task and verification fails.
5. **Receipt bundles are plain JSON** (`receipts/<task>.json`) with the full
   signed policy embedded — exportable, diffable, re-checkable by anyone.

## Run it (one command)

```bash
./run.sh
```

Creates a venv, installs `stellar-sdk`, runs the full demo: fresh testnet
accounts funded via Friendbot, owner-signed policy, 1.5 XLM capped payment
bound to the hashed result, 16/16 verification checks PASS against Horizon,
then tamper / forged-cap / replay / rogue-recipient / over-budget attacks —
all rejected or blocked before signing. Requires Python 3.10+ and network
access to Stellar testnet.

## CLI

```bash
cp policy.example.json policy.json   # fill owner + agent wallet, then sign:
export AGENT_RECEIPT_OWNER_SECRET=S...
.venv/bin/python agent_receipt.py sign-policy --policy policy.json

export AGENT_RECEIPT_SECRET=S...     # testnet payer secret
.venv/bin/python agent_receipt.py pay --policy policy.json \
  --agent research-agent --task report-1 --recipient G... \
  --amount 1.5 --prompt "..." --result "..."
.venv/bin/python agent_receipt.py verify receipts/report-1.json --owner G...
.venv/bin/python agent_receipt.py list
```

Secrets come from the environment only (`.env.example`); `.env`,
`receipts/`, and `policy.json` are gitignored.

## Wrap a real agent task

```python
from agent_receipt import Policy, receipted_task

@receipted_task(agent="research-agent", task_id="report-1",
                recipient=AGENT_WALLET, amount_xlm="1.5",
                policy=Policy.load("policy.json"),
                payer_secret=os.environ["AGENT_RECEIPT_SECRET"])
def summarize(prompt): ...   # your model/API call

result, receipt = summarize("...")   # work done, paid, receipt saved
```

See `example_agent.py`.

## On-chain enforcement (Soroban)

The Python policy layer makes violations *detectable*; the Soroban contract
in [`contract/`](contract/) makes them *impossible* for funds held by the
contract. `authorize_and_pay(recipient, amount, work_hash)` requires agent
auth, checks per-tx cap, recipient allowlist and cumulative UTC-day cap,
transfers native XLM via the SAC, and emits a `Spend` event carrying the
work hash. Each `work_hash` can be paid at most once — replay is rejected
on-chain, not just by the client's local receipts. Owner-only
`set_caps` / `add_recipient` / `withdraw(amount)` (recover unspent funds;
the agent can never withdraw).

Deployed on testnet:
[`CBBG6UCQEBL3GLWBRUCFJTCSGT2FCKNGOVMH5J6GIVQROPM5NZP6GVSM`](https://stellar.expert/explorer/testnet/contract/CBBG6UCQEBL3GLWBRUCFJTCSGT2FCKNGOVMH5J6GIVQROPM5NZP6GVSM)
(max 1.5 XLM/tx, 5 XLM/day). Agent payment of 1.5 XLM:
[`179a5d24a45ee8ec5659d41e976c3442ed82c4de992c8e149dcdab1d42d10a5e`](https://stellar.expert/explorer/testnet/tx/179a5d24a45ee8ec5659d41e976c3442ed82c4de992c8e149dcdab1d42d10a5e)
— `spent_today` 1.5 / `remaining_today` 3.5 XLM afterwards. A 10 XLM
attempt was rejected at simulation with `Error(Contract, #5)`
(`ExceedsPerTxCap`) and replaying the same work hash with
`Error(Contract, #9)` (`WorkHashAlreadyUsed`); no tokens moved either
time. The owner then withdrew the unspent 8.5 XLM in tx
[`4bf43191…bbf03a`](https://stellar.expert/explorer/testnet/tx/4bf43191fa09abf6d02b4623a3f832ed2d8e7af58042fe82a0895a56bfbbf03a),
leaving contract balance 0. Full deployment proof and redeploy steps:
[`contract/README.md`](contract/README.md).

## Testnet proof (real transactions)

- Hardened demo payment, 16/16 checks verified against Horizon:
  [`f8731274733696d50614c600571a7695e21b42a32e0a9c5d60103dc97d87fee0`](https://stellar.expert/explorer/testnet/tx/f8731274733696d50614c600571a7695e21b42a32e0a9c5d60103dc97d87fee0)
  — 1.5 XLM, memo-hash = SHA-256 of the canonical payload
  (`eb8173d3995f17008accb18f45016fa69f505c4046b4c7b8a321a70131e8c6c0`).
  This exact receipt is embedded in the web verifier.
- Earlier v1 payments:
  [`1f489169…e19e`](https://stellar.expert/explorer/testnet/tx/1f489169d66a2be098a82e08b32ff0b99542a9e7384a2a2ca35efaf8a338e19e),
  [`c21b36a5…210f5`](https://stellar.expert/explorer/testnet/tx/c21b36a5aea6929e655cba31fdad0197767a530f4685fc4307137e002ad210f5)

## Tests

```bash
.venv/bin/python -m pytest -q                          # 32 unit tests
AGENT_RECEIPT_LIVE=1 .venv/bin/python -m pytest -q     # + live testnet pay/verify/attacks (33)
```

Unit tests cover: hash binds every field, delimiter collision, Unicode
hash parity with the JS verifier, amount normalization (`1.50` = `1.5`),
policy signature + forged cap, expired policy, swapped owner (pinned),
replay duplicate task_id, cumulative daily cap, recipient allowlist,
tamper rejection, Horizon checks (failed tx / non-native asset / extra
payment op / wrong tx source rejected, operations paginated), receipt
path-traversal rejection, empty-allowlist fail-closed, bad-cap rejection
(zero/negative/NaN/Infinity/>7dp), unpinned-owner warning, SKIP (not
false PASS) history checks without a receipts directory, version
checks, backdated-`created_at` rejection against Horizon ledger time
(±600 s tolerance), invalid-amount bundles failing instead of crashing,
smuggled non-payment operations (`path_payment`/`account_merge`)
rejected, and corrupt-receipt warnings with owner-filtered daily
accounting. Contract tests (`cd contract && cargo test`, 4 tests) cover
over-cap + unlisted recipient, on-chain replay rejection, and owner
withdrawal with real SAC transfers.

## Architecture

Single-file Python (`agent_receipt.py`) on `stellar-sdk`: canonical hashing,
signed-policy enforcement and verification are pure functions (unit-tested
offline); chain access is three small functions (Friendbot funding, payment
submission with safe same-envelope retry, Horizon verification). The web
verifier (`docs/index.html`) is dependency-free HTML/JS reproducing the
canonical JSON + SHA-256 + Ed25519 check in the browser. No server, no
database — receipts and policy are JSON files.

## Limitations (honest)

- **On-chain enforcement covers contract-held funds.** The Soroban contract
  enforces caps for XLM it holds; a payer paying from their own wallet
  outside the contract is still only bound by the signed-policy/verifier
  layer (violations detectable, caps unforgeable). Contract limits: one
  agent/token/allowlist per instance, caps global not per-task, UTC-day
  window, unaudited — see `contract/README.md`.
- **Pin the owner key.** Verification checks the policy signature against
  the embedded owner; pass `--owner` (or compare the owner shown in the web
  verifier) so a payer can't swap in their own owner+policy pair.
- **Daily-cap and replay accounting (Layer 1) read the local receipts
  directory.** A verifier with only one bundle can check per-tx
  cap/allowlist/signature/expiry/hash/chain, but cumulative totals and
  task_id uniqueness need the full receipt set — an agent restarted in a
  fresh container without the old `receipts/` could re-pay a task_id
  through the classic path. The Soroban vault closes this for
  contract-held funds: used work hashes are stored on-chain and replay
  traps. (Used-hash entries are persistent storage with TTL extension;
  a production version should also handle archival/restore.)
- **`valid_until: 0` means no expiry — loudly.** It is allowed for
  convenience but never silent: paying and verifying both warn, and
  verification reports `policy_expiry_set` as WARN. Set a real
  `valid_until` for anything beyond a demo.
- **Policy expiry is enforced, revocation is rotation.** Policies carry
  `policy_id` + `valid_until` inside the signed payload; expired policies
  are rejected at pay time and receipts created after expiry fail
  verification. There is no on-chain revocation list — rotating means
  issuing a new `policy_id` and pinning it out-of-band.
- **UTC-day window boundary.** Both layers use a fixed UTC day, so an
  agent could spend the full daily cap at 23:59 UTC and again at 00:01
  UTC. A sliding 24 h window is the planned fix.
- **The receipt proves binding, not quality.** It proves this payment was
  for this exact work under this exact policy; whether the result is *good*
  is still a human/judge call.
- **Prompt/result live in the receipt file**, not on-chain (only their hash
  is). Lose the bundle and you can still see the payment and hash, but not
  reconstruct the work.
- **Deployed contract predates the latest source hardening.** The testnet
  contract above was deployed before `init()` gained `owner.require_auth()`
  (front-running guard), `remaining_today()` became saturating, and admin
  calls (`withdraw`/`set_caps`/`add_recipient`) started extending instance
  TTL. Those fixes are in `contract/src/lib.rs` with tests, but the deployed
  v2 bytecode does not contain them — redeploy is required before any
  production use. (Deploy+init back-to-back by the owner mitigated the
  init window for this deployment.) The same applies to the later
  source-only guard rejecting the contract itself as a recipient
  (`RecipientIsContract`, error 10) in `init`/`add_recipient`/
  `authorize_and_pay`: in source with a test, not in the deployed v2.
- **Used-work-hash TTL.** On-chain replay entries are persistent storage
  extended to ~500k ledgers (~30 days) on write; an entry untouched past
  its TTL can be archived, and the same work hash could then be replayed
  unless the entry is restored/extended. Production should extend TTL on
  read paths or use a longer-lived replay registry.
- **No `remove_recipient` / `rotate_agent` / `pause`.** If the agent key
  leaks, the owner's only lever is `withdraw` of all unspent funds (caps
  still bound the leak until then). Likewise `max_per_tx <= daily_cap` is
  not enforced as an invariant (daily cap still binds, so it cannot be
  exploited, only misconfigured).
- **Receipt timestamps are cross-checked against ledger time.**
  Verification rejects a receipt whose `created_at` differs from the
  Horizon transaction's ledger `created_at` by more than 600 s, and
  policy-expiry / daily-cap checks use ledger time when the chain is
  checked — a payer cannot backdate a receipt past `valid_until` or into
  yesterday. Offline verification (`check_chain=False`) cannot do this
  cross-check and reports it as SKIP. Local receipts accounting for
  *other* receipts still buckets by their stored `created_at`.
- **Payment retry loop.** Submission retries the same signed envelope up
  to 4 times (safe: same sequence number, cannot double-apply), including
  after deterministic failures such as insufficient balance, so a doomed
  payment takes ~9 s extra to surface its error.
- Testnet only as shipped; mainnet would need the network passphrase and
  Horizon URL switched and real key management.
