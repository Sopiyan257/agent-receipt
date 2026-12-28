# Spending-cap contract (Soroban, Stellar testnet)

On-chain enforcement of the AgentReceipt budget caps. The Python client
refuses over-budget payments before signing; this contract makes the
limit hold even against a payer who bypasses that code: the owner funds
the contract, and the agent can only move tokens out of it within a
per-transaction cap, a cumulative daily cap (UTC epoch-day window),
and a recipient allowlist. Every payment carries the 32-byte SHA-256
`work_hash` of the prompt+result it pays for, emitted in a `Spend`
event, and the token transfer itself is performed by the contract
(native XLM via its Stellar Asset Contract) — this is a real transfer,
not just an authorization record.

Amounts are i128 in stroops (1 XLM = 10,000,000).

## Interface

- `init(owner, agent, token, max_per_tx, daily_cap, allowed_recipients)` — one-time setup.
- `authorize_and_pay(recipient, amount, work_hash: BytesN<32>) -> i128` —
  agent authorization required; checks amount > 0, `amount <= max_per_tx`,
  recipient allowlisted, `spent_today + amount <= daily_cap` (day =
  `ledger_timestamp / 86_400`, resets on rollover); records the spend,
  transfers the token from the contract to the recipient, emits
  `Spend { recipient, work_hash, amount, spent_today, day }`, returns
  the new cumulative spend for the day. Any failed check traps with a
  typed error (`ExceedsPerTxCap` = #5, `ExceedsDailyCap` = #6,
  `RecipientNotAllowed` = #7) and no tokens move.
- `set_caps(max_per_tx, daily_cap)`, `add_recipient(recipient)` — owner-only.
- `config()`, `spent_today()`, `remaining_today()`, `balance()` — read-only.

Fund the contract by transferring the token to the contract address
(e.g. invoking `transfer` on the native SAC). The agent can never move
more than the caps, however much the contract holds.

## Testnet deployment (28 Dec 2026)

- Contract: [`CALX23H7PYBVEAQR5BYMAQTQWYSDVWQFRJ4IFVSPF3L45IU4PQSS375R`](https://stellar.expert/explorer/testnet/contract/CALX23H7PYBVEAQR5BYMAQTQWYSDVWQFRJ4IFVSPF3L45IU4PQSS375R)
- WASM upload: [`1b55c1168b1f14f4bdacd14da528b44093d34b56ad668f9636ab3f0b3495f7db`](https://stellar.expert/explorer/testnet/tx/1b55c1168b1f14f4bdacd14da528b44093d34b56ad668f9636ab3f0b3495f7db)
  (WASM hash `5b9efc44635fa04c0228db6cec7831255a59aeea5db3566e45b31270027f0c2e`, 7,663 bytes optimized)
- Deploy: [`31fbeb3057a9042cf9cfc0262ae9d32437d024e6cada949a51acfda58018da19`](https://stellar.expert/explorer/testnet/tx/31fbeb3057a9042cf9cfc0262ae9d32437d024e6cada949a51acfda58018da19)
- Init (owner `GANBW24V3VKQQLA7WZVUTUL6CPOF4TJKYLZQBCB4LGPA63N7ONJITRPJ`,
  agent `GBDFT2VS3C7QK4VJ3KSGIJOZ6DU4BAMWJMU2EC7KIK5TP6EFLE4GB656`,
  token = native SAC `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`,
  max 1.5 XLM/tx, daily cap 5 XLM, allowlist =
  [`GAIW65VQY622IXCRATFGVZX6ZRQKG3FJRKXO3QSEUTNOEDIVEPKK6GFT`]):
  [`a4699996e7410159fec74c9ff706bf6d9397d42129a2ad1eef567cd477da7f19`](https://stellar.expert/explorer/testnet/tx/a4699996e7410159fec74c9ff706bf6d9397d42129a2ad1eef567cd477da7f19)
- Fund contract with 10 XLM:
  [`6d27a74c55740d63607088af569b25a5252664e8ac481dfd254336d52c490851`](https://stellar.expert/explorer/testnet/tx/6d27a74c55740d63607088af569b25a5252664e8ac481dfd254336d52c490851)
- Agent pays 1.5 XLM, `work_hash`
  `5fcdca3c519c6d7bda96a8905e546eb9a9b4ec65895863fb4251bf9763413a87`
  (= SHA-256 of `"Summarize the report\n---\nReport summary: caps enforced on-chain."`):
  [`612797044335b20a0c5980ffc45dbac04a17f9ec43bbfac8590c8da5a2be2d07`](https://stellar.expert/explorer/testnet/tx/612797044335b20a0c5980ffc45dbac04a17f9ec43bbfac8590c8da5a2be2d07)
  — SAC `transfer` event contract → recipient 15,000,000 stroops plus the
  `Spend` event; recipient balance 10,000 → 10,001.5 XLM, contract
  balance 8.5 XLM, `spent_today` 1.5 XLM, `remaining_today` 3.5 XLM.
- Over-cap attempt (10 XLM vs 1.5 XLM per-tx cap): rejected at
  simulation with `Error(Contract, #5)` (`ExceedsPerTxCap`); no
  transaction submitted, no tokens moved.

## Build / redeploy

Requires Rust (≥1.84, `wasm32v1-none` target) and Stellar CLI 30.x
(testnet protocol 30; `soroban-sdk` 30).

```bash
rustup target add wasm32v1-none
stellar contract build          # target/wasm32v1-none/release/spending_cap.wasm
cargo test                      # 1 unit test: over-cap + unlisted recipient rejected
stellar keys generate owner --network testnet --fund
stellar contract deploy --wasm target/wasm32v1-none/release/spending_cap.wasm \
  --source-account owner --network testnet
stellar contract invoke --id <C...> --source-account owner --network testnet -- \
  init --owner <G...> --agent <G...> \
  --token CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC \
  --max_per_tx 15000000 --daily_cap 50000000 \
  --allowed_recipients '["<G...>"]'
# fund the contract, then as the agent:
stellar contract invoke --id <C...> --source-account agent --network testnet -- \
  authorize_and_pay --recipient <G...> --amount 15000000 --work_hash <64-hex>
```

## Limitations (honest)

- `init` is a separate call after deploy (not a constructor), so deploy
  and init should be done back-to-back by the owner; whoever inits
  first sets the config. A `__constructor` would remove that window.
- One agent, one token, one allowlist per contract instance; caps are
  global, not per-task (the Python client's per-task caps remain the
  finer-grained layer).
- Daily window is the UTC epoch day, not a rolling 24 h window.
- No owner withdrawal function: funds above what the agent can spend
  under the caps stay in the contract until caps are raised. Deliberate
  for the demo (the cap is credible), but a production version needs a
  governed exit.
- Testnet only as deployed; unaudited.
