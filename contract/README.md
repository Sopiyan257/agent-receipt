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
- `withdraw(amount)` — owner-only (`owner.require_auth()`); transfers
  unspent funds back to the owner and emits `Withdraw { owner, amount }`.
  The agent can never withdraw.
- `work_hash_used(work_hash) -> bool` — replay check. Used work hashes are
  stored in persistent storage; `authorize_and_pay` traps with
  `WorkHashAlreadyUsed` (#9) if the same hash is paid twice.
- `config()`, `spent_today()`, `remaining_today()`, `balance()` — read-only.

Fund the contract by transferring the token to the contract address
(e.g. invoking `transfer` on the native SAC). The agent can never move
more than the caps, however much the contract holds.

## Testnet deployment (28 Dec 2026, v2 with withdraw + replay protection)

- Contract: [`CBBG6UCQEBL3GLWBRUCFJTCSGT2FCKNGOVMH5J6GIVQROPM5NZP6GVSM`](https://stellar.expert/explorer/testnet/contract/CBBG6UCQEBL3GLWBRUCFJTCSGT2FCKNGOVMH5J6GIVQROPM5NZP6GVSM)
- WASM upload: [`a523aab542973be4f198031a3fdf5156c06b523d806f303eba0552cb25049448`](https://stellar.expert/explorer/testnet/tx/a523aab542973be4f198031a3fdf5156c06b523d806f303eba0552cb25049448)
  (WASM hash `ddc389c92b64982ef21f91fd7aee85997470fed2115f754fa02d50cac352424e`, 8,982 bytes)
- Deploy: [`5dad3fc6545cc7d2367b9d3151f12f6cc8a4b01356ff818512e01c4d0429d47c`](https://stellar.expert/explorer/testnet/tx/5dad3fc6545cc7d2367b9d3151f12f6cc8a4b01356ff818512e01c4d0429d47c)
- Init (owner `GANBW24V3VKQQLA7WZVUTUL6CPOF4TJKYLZQBCB4LGPA63N7ONJITRPJ`,
  agent `GBDFT2VS3C7QK4VJ3KSGIJOZ6DU4BAMWJMU2EC7KIK5TP6EFLE4GB656`,
  token = native SAC `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`,
  max 1.5 XLM/tx, daily cap 5 XLM, allowlist =
  [`GAIW65VQY622IXCRATFGVZX6ZRQKG3FJRKXO3QSEUTNOEDIVEPKK6GFT`]):
  [`7914aba706973868889c31245019e744b03dc2d1773b4eda1c8c85a8843e29af`](https://stellar.expert/explorer/testnet/tx/7914aba706973868889c31245019e744b03dc2d1773b4eda1c8c85a8843e29af)
- Fund contract with 10 XLM:
  [`4fac71da4f7e97ee9a3f1ae6e28a1d81b3588737de44c29e5a07b0215b02b8e1`](https://stellar.expert/explorer/testnet/tx/4fac71da4f7e97ee9a3f1ae6e28a1d81b3588737de44c29e5a07b0215b02b8e1)
- Agent pays 1.5 XLM, `work_hash`
  `9486af689ebe14cf2ae65e11c13530c96e7b4315bdcfe5ca2dc29a2db7d8e150`:
  [`179a5d24a45ee8ec5659d41e976c3442ed82c4de992c8e149dcdab1d42d10a5e`](https://stellar.expert/explorer/testnet/tx/179a5d24a45ee8ec5659d41e976c3442ed82c4de992c8e149dcdab1d42d10a5e)
  — SAC `transfer` event contract → recipient 15,000,000 stroops plus the
  `Spend` event; `spent_today` 1.5 XLM, `remaining_today` 3.5 XLM.
- Over-cap attempt (10 XLM vs 1.5 XLM per-tx cap): rejected at
  simulation with `Error(Contract, #5)` (`ExceedsPerTxCap`); no
  transaction submitted, no tokens moved.
- Replay attempt (same `work_hash`, 1.5 XLM): rejected at simulation
  with `Error(Contract, #9)` (`WorkHashAlreadyUsed`); no tokens moved.
- Owner withdraws unspent 8.5 XLM:
  [`4bf43191fa09abf6d02b4623a3f832ed2d8e7af58042fe82a0895a56bfbbf03a`](https://stellar.expert/explorer/testnet/tx/4bf43191fa09abf6d02b4623a3f832ed2d8e7af58042fe82a0895a56bfbbf03a)
  — SAC transfer contract → owner 85,000,000 stroops plus `Withdraw`
  event; contract `balance()` = 0 afterwards.

Previous v1 deployment (no withdraw/replay):
`CALX23H7PYBVEAQR5BYMAQTQWYSDVWQFRJ4IFVSPF3L45IU4PQSS375R`, agent payment
[`612797044335b20a0c5980ffc45dbac04a17f9ec43bbfac8590c8da5a2be2d07`](https://stellar.expert/explorer/testnet/tx/612797044335b20a0c5980ffc45dbac04a17f9ec43bbfac8590c8da5a2be2d07).

## Build / redeploy

Requires Rust (≥1.84, `wasm32v1-none` target) and Stellar CLI 30.x
(testnet protocol 30; `soroban-sdk` 30).

```bash
rustup target add wasm32v1-none
stellar contract build          # target/wasm32v1-none/release/spending_cap.wasm
cargo test                      # 3 unit tests: caps/allowlist, replay + withdraw (real SAC), remaining_today saturation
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
  and init should be done back-to-back by the owner. Current source
  requires `owner.require_auth()` in `init`, so only the named owner can
  initialize — **but the deployed v2 contract above predates that fix**
  (and the `remaining_today` saturation, admin `extend_ttl`, and
  `RecipientIsContract` self-recipient guard fixes);
  redeploy from current source before production use. A `__constructor`
  would remove the window entirely.
- No `remove_recipient`, `rotate_agent`, or `pause`: if the agent key
  leaks, the owner must `withdraw` all unspent funds. `max_per_tx <=
  daily_cap` is not enforced as an invariant (daily cap still binds).
- Used-work-hash entries get a one-time TTL extension (~500k ledgers,
  ~30 days) on write; untouched entries can be archived after that and
  the hash could be replayed unless restored/extended.
- One agent, one token, one allowlist per contract instance; caps are
  global, not per-task (the Python client's per-task caps remain the
  finer-grained layer).
- Daily window is the UTC epoch day, not a rolling 24 h window: the full
  daily cap could be spent at 23:59 UTC and again at 00:01 UTC. Sliding
  24 h window is the planned fix.
- Used work hashes live in persistent storage with TTL extension on
  write; entries not touched for a long time can be archived and would
  need restore before the replay check sees them again.
- Testnet only as deployed; unaudited.
