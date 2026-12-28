# AgentReceipt

**Budget-capped agent payments on Stellar, cryptographically bound to the work they pay for.**

Built for Stellar Hacks: Full Orbit. Runs on Stellar **testnet** (no real funds).

## The problem

AI agents increasingly pay for work — inference sessions, research tasks, API
calls — but the payment, the result, and the owner's budget limit live in
separate places. After the fact, nobody can audit *who paid what, to whom,
for which exact result, and whether it was within budget*. A payment receipt
that doesn't reference the work proves nothing; a result without a payment
reference can be swapped.

## How it works

1. **Owner sets a budget cap** per agent and task (`caps.json`, see
   `caps.example.json`). Exact-task caps override wildcard (`*`) caps.
2. **Agent finishes a task.** The prompt and result are hashed:
   `SHA-256(prompt + "\n---\n" + result)`.
3. **Payment is sent on Stellar with the hash as the memo-hash.** Stellar's
   memo-hash field is exactly 32 bytes, so the full SHA-256 fits — no
   truncation, no off-chain reference scheme. Payment and proof of work are
   bound in a single transaction. Over-budget payments are blocked *before*
   signing.
4. **Anyone verifies independently.** The verifier pulls the transaction from
   Horizon and checks four things: the work still hashes to the claimed
   digest, the amount is within the recorded cap, the on-chain memo-hash
   matches, and the payment's sender/recipient/amount match the receipt.
   Change one byte of the result and verification fails.
5. **Receipt bundles are plain JSON** (`receipts/<task>.json`) — exportable,
   diffable, re-checkable by anyone with the file and Horizon access.

## Run it (one command)

```bash
./run.sh
```

That creates a venv, installs `stellar-sdk`, then runs the full demo: fresh
testnet accounts funded via Friendbot, a capped 1.5 XLM payment bound to a
hashed result, independent Horizon verification, a tamper test (one byte
changed → rejected), and an over-budget test (10 XLM vs 5 XLM cap → blocked
before signing). Requires Python 3.10+ and network access to Stellar testnet.

## CLI

```bash
.venv/bin/python agent_receipt.py demo                 # full demo above
cp caps.example.json caps.json                         # your budget caps
export AGENT_RECEIPT_SECRET=S...                       # testnet payer secret
.venv/bin/python agent_receipt.py pay --agent research-agent --task report-1 \
  --recipient G... --amount 1.5 --prompt "..." --result "..."
.venv/bin/python agent_receipt.py verify receipts/report-1.json
.venv/bin/python agent_receipt.py list
```

Secrets come from the environment only (`.env.example` shows the variable;
`.env`, `receipts/`, and `caps.json` are gitignored).

## Testnet proof (real transactions)

- Demo payment, verified against Horizon:
  [`1f489169d66a2be098a82e08b32ff0b99542a9e7384a2a2ca35efaf8a338e19e`](https://stellar.expert/explorer/testnet/tx/1f489169d66a2be098a82e08b32ff0b99542a9e7384a2a2ca35efaf8a338e19e)
  — 1.5 XLM, memo-hash = SHA-256 of the demo prompt+result
  (`0a202bba660c8b59c73dc784b21f5e7e111a5918a3e659a80034c22c5d910aa1`).
- Earlier verified payment:
  [`c21b36a5aea6929e655cba31fdad0197767a530f4685fc4307137e002ad210f5`](https://stellar.expert/explorer/testnet/tx/c21b36a5aea6929e655cba31fdad0197767a530f4685fc4307137e002ad210f5)

## Tests

```bash
.venv/bin/python -m pytest -q                          # 6 unit tests
AGENT_RECEIPT_LIVE=1 .venv/bin/python -m pytest -q     # + live testnet pay/verify/tamper
```

## Architecture

Single-file Python (`agent_receipt.py`, ~330 lines) on `stellar-sdk`:
hashing and cap logic are pure functions (unit-tested offline); chain access
is three small functions (Friendbot funding, payment submission with safe
same-envelope retry, Horizon verification). No server, no database — receipts
are JSON files, caps are a JSON file.

## Limitations (honest)

- **Cap enforcement is client-side.** The payer's software refuses
  over-budget payments and the verifier flags them, but nothing on-chain
  stops a payer who bypasses this code. A Soroban escrow/allowance contract
  is the natural next step for on-chain enforcement.
- **The receipt proves binding, not quality.** It proves this payment was
  for this exact prompt+result; whether the result is *good* is still a
  human/judge call.
- **Prompt/result live in the receipt file**, not on-chain (only their hash
  is). Lose the bundle and you can still see the payment and hash, but not
  reconstruct the work.
- Testnet only as shipped; mainnet would need the network passphrase and
  Horizon URL switched and real key management.
