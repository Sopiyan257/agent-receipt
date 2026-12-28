# AgentReceipt

**Budget-capped agent payments on Stellar, cryptographically bound to the work they pay for.**

Built for Stellar Hacks: Full Orbit. Runs on Stellar **testnet** (no real funds).

- **Live web verifier:** open [`docs/index.html`](docs/index.html) (or serve the
  repo with GitHub Pages) — click *Load demo receipt*, see ✅ VERIFIED against
  live Horizon data, edit one character of the result, watch it flip to
  ❌ TAMPERED in real time. No install.
- **One-command demo:** `./run.sh` — signed policy, capped payment, independent
  verification, and five attack tests (tamper, forged cap, replay,
  non-allowlisted recipient, over-budget), all rejected.
- **Testnet proof:** tx
  [`69731646e3a22c72a089c51f96fcefbc00342b18a3c71a12ac94f8277e14d303`](https://stellar.expert/explorer/testnet/tx/69731646e3a22c72a089c51f96fcefbc00342b18a3c71a12ac94f8277e14d303)
  — 1.5 XLM, memo-hash `5a5ba5d4…523fde` = SHA-256 of the canonical work payload.
- **Soroban spending-cap contract (on-chain enforcement):**
  [`CALX23H7PYBVEAQR5BYMAQTQWYSDVWQFRJ4IFVSPF3L45IU4PQSS375R`](https://stellar.expert/explorer/testnet/contract/CALX23H7PYBVEAQR5BYMAQTQWYSDVWQFRJ4IFVSPF3L45IU4PQSS375R)
  — agent paid 1.5 XLM through it in tx
  [`61279704…2d07`](https://stellar.expert/explorer/testnet/tx/612797044335b20a0c5980ffc45dbac04a17f9ec43bbfac8590c8da5a2be2d07);
  a 10 XLM attempt was rejected on-chain (`ExceedsPerTxCap`). See
  [`contract/README.md`](contract/README.md).

## The problem

AI agents increasingly pay for work — inference sessions, research tasks, API
calls — but the payment, the result, and the owner's budget limit live in
separate places. After the fact, nobody can audit *who paid what, to whom,
for which exact result, and whether it was within budget*. A payment receipt
that doesn't reference the work proves nothing; a result without a payment
reference can be swapped; a cap recorded in an unsigned file can be forged.

## Why Stellar

Stellar is built for exactly this: payments settle in ~5 seconds for a
fraction of a cent, the native **memo-hash field is exactly 32 bytes** — a
full SHA-256 fits with no truncation and no off-chain reference scheme — and
Horizon gives anyone a public, independent verification path, and Soroban
contracts enforce the spending cap on-chain (deployed — see below).

## How it works

```mermaid
flowchart LR
    O[Owner] -->|signs Ed25519 policy:<br/>per-tx cap, daily cap,<br/>recipient allowlist| P[policy.json]
    A[Agent finishes task] --> H[Canonical-JSON payload<br/>version, agent, task_id, recipient,<br/>amount, cap, timestamp, prompt, result]
    H -->|SHA-256| M[memo-hash]
    P -->|enforced before signing| PAY[Stellar payment<br/>+ memo-hash]
    M --> PAY
    PAY --> TX[(Stellar testnet tx)]
    TX --> V[Independent verifier<br/>Python CLI or web page]
    R[Receipt bundle JSON<br/>work + signed policy + tx hash] --> V
    V -->|recompute hash, check owner signature,<br/>cap, allowlist, daily total, task_id unique,<br/>memo-hash + payment via Horizon| OK{VERIFIED /<br/>REJECTED}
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
bound to the hashed result, 8/8 verification checks PASS against Horizon,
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
work hash. Owner-only `set_caps` / `add_recipient`.

Deployed on testnet:
[`CALX23H7PYBVEAQR5BYMAQTQWYSDVWQFRJ4IFVSPF3L45IU4PQSS375R`](https://stellar.expert/explorer/testnet/contract/CALX23H7PYBVEAQR5BYMAQTQWYSDVWQFRJ4IFVSPF3L45IU4PQSS375R)
(max 1.5 XLM/tx, 5 XLM/day). Agent payment of 1.5 XLM:
[`612797044335b20a0c5980ffc45dbac04a17f9ec43bbfac8590c8da5a2be2d07`](https://stellar.expert/explorer/testnet/tx/612797044335b20a0c5980ffc45dbac04a17f9ec43bbfac8590c8da5a2be2d07)
— recipient balance +1.5 XLM, `spent_today` 1.5 / `remaining_today` 3.5 XLM
afterwards. A 10 XLM attempt was rejected at simulation with
`Error(Contract, #5)` (`ExceedsPerTxCap`); no tokens moved. Full deployment
proof and redeploy steps: [`contract/README.md`](contract/README.md).

## Testnet proof (real transactions)

- Hardened demo payment, 8/8 checks verified against Horizon:
  [`69731646e3a22c72a089c51f96fcefbc00342b18a3c71a12ac94f8277e14d303`](https://stellar.expert/explorer/testnet/tx/69731646e3a22c72a089c51f96fcefbc00342b18a3c71a12ac94f8277e14d303)
  — 1.5 XLM, memo-hash = SHA-256 of the canonical payload
  (`5a5ba5d4d7cedc5ff22f3f4fab50b251905d44397b9dadc2de7276ee4e523fde`).
  This exact receipt is embedded in the web verifier.
- Earlier v1 payments:
  [`1f489169…e19e`](https://stellar.expert/explorer/testnet/tx/1f489169d66a2be098a82e08b32ff0b99542a9e7384a2a2ca35efaf8a338e19e),
  [`c21b36a5…210f5`](https://stellar.expert/explorer/testnet/tx/c21b36a5aea6929e655cba31fdad0197767a530f4685fc4307137e002ad210f5)

## Tests

```bash
.venv/bin/python -m pytest -q                          # 15 unit tests
AGENT_RECEIPT_LIVE=1 .venv/bin/python -m pytest -q     # + live testnet pay/verify/attacks (16)
```

Unit tests cover: hash binds every field, delimiter collision, policy
signature + forged cap, swapped owner (pinned), replay duplicate task_id,
cumulative daily cap, recipient allowlist, tamper rejection.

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
  window, no owner withdrawal yet, unaudited — see `contract/README.md`.
- **Pin the owner key.** Verification checks the policy signature against
  the embedded owner; pass `--owner` (or compare the owner shown in the web
  verifier) so a payer can't swap in their own owner+policy pair.
- **Daily-cap accounting reads the local receipts directory.** A verifier
  with only one bundle can check per-tx cap/allowlist/signature/hash/chain,
  but cumulative totals need the full receipt set.
- **The receipt proves binding, not quality.** It proves this payment was
  for this exact work under this exact policy; whether the result is *good*
  is still a human/judge call.
- **Prompt/result live in the receipt file**, not on-chain (only their hash
  is). Lose the bundle and you can still see the payment and hash, but not
  reconstruct the work.
- Testnet only as shipped; mainnet would need the network passphrase and
  Horizon URL switched and real key management.
