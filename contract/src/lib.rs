//! AgentReceipt spending-cap contract (Stellar / Soroban, testnet).
//!
//! The owner funds this contract with the native-asset Stellar Asset
//! Contract (SAC) token and sets two hard limits for one agent:
//! a per-transaction cap and a cumulative daily cap (UTC epoch-day
//! window, `ledger_timestamp / 86_400`). The agent can only pay
//! allowlisted recipients, and every payment carries the 32-byte
//! SHA-256 `work_hash` of the prompt+result it pays for, emitted in
//! the `Spend` event. Unlike the client-side cap in `agent_receipt.py`,
//! these limits are enforced by the contract itself: an over-cap call
//! traps and no tokens move.
//!
//! Amounts are i128 in the token's smallest unit (stroops for XLM,
//! 1 XLM = 10_000_000).
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, BytesN,
    Env, Vec,
};

const DAY_SECONDS: u64 = 86_400;
// Keep instance storage alive for roughly 30 days of ledgers at a time.
const TTL_THRESHOLD: u32 = 100_000;
const TTL_EXTEND_TO: u32 = 500_000;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidAmount = 3,
    InvalidCap = 4,
    ExceedsPerTxCap = 5,
    ExceedsDailyCap = 6,
    RecipientNotAllowed = 7,
    EmptyAllowlist = 8,
    WorkHashAlreadyUsed = 9,
    RecipientIsContract = 10,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub owner: Address,
    pub agent: Address,
    pub token: Address,
    pub max_per_tx: i128,
    pub daily_cap: i128,
    pub allowed_recipients: Vec<Address>,
    pub spent_today: i128,
    pub day: u64,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Config,
    UsedWorkHash(BytesN<32>),
}

/// Emitted on every successful capped payment. `work_hash` is the
/// SHA-256 of the work being paid for, so the payment, the budget
/// check, and the proof of work are bound in one transaction.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Spend {
    #[topic]
    pub recipient: Address,
    #[topic]
    pub work_hash: BytesN<32>,
    pub amount: i128,
    pub spent_today: i128,
    pub day: u64,
}

/// Emitted when the owner withdraws unspent funds.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Withdraw {
    #[topic]
    pub owner: Address,
    pub amount: i128,
}

#[contract]
pub struct SpendingCap;

#[contractimpl]
impl SpendingCap {
    /// One-time setup. `token` is the SAC address (native XLM on
    /// testnet: CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC).
    /// Fund the contract afterwards by transferring that token to the
    /// contract address; the agent can never move more than the caps,
    /// no matter how much the contract holds.
    pub fn init(
        env: Env,
        owner: Address,
        agent: Address,
        token: Address,
        max_per_tx: i128,
        daily_cap: i128,
        allowed_recipients: Vec<Address>,
    ) -> Result<(), Error> {
        // Only the named owner may initialize: without this, anyone could
        // front-run init after deploy and lock in their own config.
        owner.require_auth();
        if env.storage().instance().has(&DataKey::Config) {
            return Err(Error::AlreadyInitialized);
        }
        if max_per_tx <= 0 || daily_cap <= 0 {
            return Err(Error::InvalidCap);
        }
        if allowed_recipients.is_empty() {
            return Err(Error::EmptyAllowlist);
        }
        // Paying the contract itself would burn daily cap, mark the work
        // hash used, and emit a fake Spend with no value leaving.
        if allowed_recipients.contains(&env.current_contract_address()) {
            return Err(Error::RecipientIsContract);
        }
        let config = Config {
            owner,
            agent,
            token,
            max_per_tx,
            daily_cap,
            allowed_recipients,
            spent_today: 0,
            day: Self::current_day(&env),
        };
        env.storage().instance().set(&DataKey::Config, &config);
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        Ok(())
    }

    /// Pay `recipient` `amount` from the contract balance, if and only
    /// if the agent authorized this call, the amount is within the
    /// per-transaction cap, the recipient is allowlisted, and the
    /// cumulative spend for the current UTC day stays within the
    /// daily cap. Returns the new cumulative spend for today.
    pub fn authorize_and_pay(
        env: Env,
        recipient: Address,
        amount: i128,
        work_hash: BytesN<32>,
    ) -> Result<i128, Error> {
        let mut config = Self::load(&env)?;
        config.agent.require_auth();

        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        if amount > config.max_per_tx {
            return Err(Error::ExceedsPerTxCap);
        }
        if recipient == env.current_contract_address() {
            return Err(Error::RecipientIsContract);
        }
        if !config.allowed_recipients.contains(&recipient) {
            return Err(Error::RecipientNotAllowed);
        }

        // Replay protection: each work_hash can be paid at most once,
        // enforced on-chain (not just by the client's local receipts).
        let used_key = DataKey::UsedWorkHash(work_hash.clone());
        if env.storage().persistent().has(&used_key) {
            return Err(Error::WorkHashAlreadyUsed);
        }

        let today = Self::current_day(&env);
        if today != config.day {
            config.day = today;
            config.spent_today = 0;
        }
        let new_spent = config
            .spent_today
            .checked_add(amount)
            .ok_or(Error::ExceedsDailyCap)?;
        if new_spent > config.daily_cap {
            return Err(Error::ExceedsDailyCap);
        }
        config.spent_today = new_spent;

        // Record the spend before the transfer; if the transfer traps
        // (e.g. contract underfunded) the whole transaction rolls back,
        // so a failed payment never consumes budget.
        env.storage().instance().set(&DataKey::Config, &config);
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        env.storage().persistent().set(&used_key, &true);
        env.storage()
            .persistent()
            .extend_ttl(&used_key, TTL_THRESHOLD, TTL_EXTEND_TO);

        token::Client::new(&env, &config.token).transfer(
            &env.current_contract_address(),
            &recipient,
            &amount,
        );

        Spend {
            recipient,
            work_hash,
            amount,
            spent_today: new_spent,
            day: today,
        }
        .publish(&env);

        Ok(new_spent)
    }

    /// Owner-only: withdraw unspent funds back to the owner. The agent
    /// can never call this; only the owner who funded the contract can
    /// recover funds above what the caps let the agent spend.
    pub fn withdraw(env: Env, amount: i128) -> Result<(), Error> {
        let config = Self::load(&env)?;
        config.owner.require_auth();
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        token::Client::new(&env, &config.token).transfer(
            &env.current_contract_address(),
            &config.owner,
            &amount,
        );
        Withdraw {
            owner: config.owner.clone(),
            amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Whether this work_hash has already been paid (replay check).
    pub fn work_hash_used(env: Env, work_hash: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::UsedWorkHash(work_hash))
    }

    /// Owner-only: adjust the caps (e.g. tighten after a bad day).
    pub fn set_caps(env: Env, max_per_tx: i128, daily_cap: i128) -> Result<(), Error> {
        let mut config = Self::load(&env)?;
        config.owner.require_auth();
        if max_per_tx <= 0 || daily_cap <= 0 {
            return Err(Error::InvalidCap);
        }
        config.max_per_tx = max_per_tx;
        config.daily_cap = daily_cap;
        env.storage().instance().set(&DataKey::Config, &config);
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        Ok(())
    }

    /// Owner-only: allow one more recipient.
    pub fn add_recipient(env: Env, recipient: Address) -> Result<(), Error> {
        let mut config = Self::load(&env)?;
        config.owner.require_auth();
        if recipient == env.current_contract_address() {
            return Err(Error::RecipientIsContract);
        }
        if !config.allowed_recipients.contains(&recipient) {
            config.allowed_recipients.push_back(recipient);
            env.storage().instance().set(&DataKey::Config, &config);
        }
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        Ok(())
    }

    pub fn config(env: Env) -> Result<Config, Error> {
        Self::load(&env)
    }

    /// Cumulative spend in the current UTC day (0 after rollover).
    pub fn spent_today(env: Env) -> Result<i128, Error> {
        let config = Self::load(&env)?;
        if Self::current_day(&env) != config.day {
            Ok(0)
        } else {
            Ok(config.spent_today)
        }
    }

    pub fn remaining_today(env: Env) -> Result<i128, Error> {
        let config = Self::load(&env)?;
        let spent = if Self::current_day(&env) != config.day {
            0
        } else {
            config.spent_today
        };
        // saturating: owner may lower daily_cap below spent_today.
        Ok(config.daily_cap.saturating_sub(spent).max(0))
    }

    /// Token balance currently held by the contract.
    pub fn balance(env: Env) -> Result<i128, Error> {
        let config = Self::load(&env)?;
        Ok(token::Client::new(&env, &config.token).balance(&env.current_contract_address()))
    }

    fn load(env: &Env) -> Result<Config, Error> {
        env.storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(Error::NotInitialized)
    }

    fn current_day(env: &Env) -> u64 {
        env.ledger().timestamp() / DAY_SECONDS
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::Address as _;
    use soroban_sdk::vec;

    #[test]
    fn over_cap_and_unlisted_recipient_are_rejected() {
        let env = Env::default();
        env.mock_all_auths();
        let owner = Address::generate(&env);
        let agent = Address::generate(&env);
        let token = Address::generate(&env);
        let recipient = Address::generate(&env);
        let stranger = Address::generate(&env);
        let id = env.register(SpendingCap, ());
        let client = SpendingCapClient::new(&env, &id);
        client.init(
            &owner,
            &agent,
            &token,
            &15_000_000, // 1.5 XLM per tx
            &50_000_000, // 5 XLM per day
            &vec![&env, recipient.clone()],
        );
        let hash = BytesN::from_array(&env, &[7u8; 32]);
        // 10 XLM > 1.5 XLM per-tx cap: rejected before any transfer.
        assert_eq!(
            client.try_authorize_and_pay(&recipient, &100_000_000, &hash),
            Err(Ok(Error::ExceedsPerTxCap))
        );
        // Within cap but not allowlisted: rejected.
        assert_eq!(
            client.try_authorize_and_pay(&stranger, &10_000_000, &hash),
            Err(Ok(Error::RecipientNotAllowed))
        );
        assert_eq!(client.spent_today(), 0);
    }

    #[test]
    fn pay_replay_rejected_and_owner_withdraws() {
        let env = Env::default();
        env.mock_all_auths();
        let owner = Address::generate(&env);
        let agent = Address::generate(&env);
        let recipient = Address::generate(&env);
        // Real Stellar Asset Contract so transfers actually move balances.
        let sac = env.register_stellar_asset_contract_v2(owner.clone());
        let token = sac.address();
        let token_client = token::Client::new(&env, &token);
        let id = env.register(SpendingCap, ());
        let client = SpendingCapClient::new(&env, &id);
        client.init(
            &owner,
            &agent,
            &token,
            &15_000_000,
            &50_000_000,
            &vec![&env, recipient.clone()],
        );
        token::StellarAssetClient::new(&env, &token).mint(&id, &100_000_000);
        let hash = BytesN::from_array(&env, &[9u8; 32]);
        assert_eq!(client.authorize_and_pay(&recipient, &15_000_000, &hash), 15_000_000);
        assert_eq!(token_client.balance(&recipient), 15_000_000);
        assert!(client.work_hash_used(&hash));
        // Same work_hash again: on-chain replay rejection, no tokens move.
        assert_eq!(
            client.try_authorize_and_pay(&recipient, &15_000_000, &hash),
            Err(Ok(Error::WorkHashAlreadyUsed))
        );
        assert_eq!(token_client.balance(&recipient), 15_000_000);
        // Owner withdraws the unspent remainder.
        client.withdraw(&85_000_000);
        assert_eq!(token_client.balance(&owner), 85_000_000);
        assert_eq!(client.balance(), 0);
        // Invalid withdraw amount rejected.
        assert_eq!(client.try_withdraw(&0), Err(Ok(Error::InvalidAmount)));
    }
    #[test]
    fn contract_itself_cannot_be_recipient() {
        let env = Env::default();
        env.mock_all_auths();
        let owner = Address::generate(&env);
        let agent = Address::generate(&env);
        let token = Address::generate(&env);
        let recipient = Address::generate(&env);
        let id = env.register(SpendingCap, ());
        let client = SpendingCapClient::new(&env, &id);
        // init with the contract in its own allowlist: rejected.
        assert_eq!(
            client.try_init(&owner, &agent, &token, &15_000_000,
                            &50_000_000, &vec![&env, id.clone()]),
            Err(Ok(Error::RecipientIsContract))
        );
        client.init(&owner, &agent, &token, &15_000_000, &50_000_000,
                    &vec![&env, recipient.clone()]);
        assert_eq!(client.try_add_recipient(&id),
                   Err(Ok(Error::RecipientIsContract)));
        let hash = BytesN::from_array(&env, &[5u8; 32]);
        assert_eq!(
            client.try_authorize_and_pay(&id, &10_000_000, &hash),
            Err(Ok(Error::RecipientIsContract))
        );
    }

    #[test]
    fn remaining_today_saturates_when_cap_lowered_below_spent() {
        let env = Env::default();
        env.mock_all_auths();
        let owner = Address::generate(&env);
        let agent = Address::generate(&env);
        let recipient = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(owner.clone());
        let token = sac.address();
        let id = env.register(SpendingCap, ());
        let client = SpendingCapClient::new(&env, &id);
        client.init(&owner, &agent, &token, &15_000_000, &50_000_000,
                    &vec![&env, recipient.clone()]);
        token::StellarAssetClient::new(&env, &token).mint(&id, &100_000_000);
        let hash = BytesN::from_array(&env, &[3u8; 32]);
        client.authorize_and_pay(&recipient, &15_000_000, &hash);
        // Owner tightens daily cap below what was already spent today:
        // remaining must saturate at 0, not panic/underflow.
        client.set_caps(&15_000_000, &10_000_000);
        assert_eq!(client.remaining_today(), 0);
    }
}
