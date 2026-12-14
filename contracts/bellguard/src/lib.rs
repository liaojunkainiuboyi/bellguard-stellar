#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, xdr::ToXdr,
    Address, Bytes, BytesN, Env, MuxedAddress, Vec,
};

const SECONDS_PER_DAY: u64 = 86_400;
pub(crate) const MLDSA_CONTEXT: &[u8] = b"bellguard-p30-v1";

// ~5 seconds per Stellar ledger => 17,280 ledgers/day, 518,400 ledgers (~30 days).
const INSTANCE_TTL_THRESHOLD: u32 = 17_280;
const INSTANCE_TTL_EXTEND_TO: u32 = 518_400;
const PERSISTENT_TTL_THRESHOLD: u32 = 17_280;
const PERSISTENT_TTL_EXTEND_TO: u32 = 518_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum BellGuardError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    AgentNotFound = 3,
    AgentPaused = 4,
    MerchantNotAllowed = 5,
    ExceedsPerTxLimit = 6,
    ExceedsDailyLimit = 7,
    InvalidAmount = 8,
    InvalidNonce = 9,
    MissingMuxedAgentId = 10,
    WrongVaultTarget = 11,
    AgentAlreadyExists = 12,
    InsufficientVaultBalance = 13,
    Overflow = 14,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentPolicy {
    pub agent_id: u64,
    pub pq_pubkey: BytesN<1312>, // NIST FIPS 204 ML-DSA-44 verifying key
    pub per_tx_limit: i128,
    pub daily_limit: i128,
    pub spent_today: i128,
    pub day_bucket: u64,
    pub nonce: u64,
    pub active: bool,
    pub allowed_merchants: Vec<Address>,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Token,
    Agent(u64),
    TotalSettled,
    TxCount,
}

#[contractevent(topics = ["init"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultInitialized {
    #[topic]
    pub admin: Address,
    pub payment_token: Address,
}

#[contractevent(topics = ["reg_agt"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRegistered {
    #[topic]
    pub agent_id: u64,
    pub per_tx_limit: i128,
    pub daily_limit: i128,
}

#[contractevent(topics = ["upd_agt"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentLimitsUpdated {
    #[topic]
    pub agent_id: u64,
    pub per_tx_limit: i128,
    pub daily_limit: i128,
}

#[contractevent(topics = ["agt_act"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentStatusChanged {
    #[topic]
    pub agent_id: u64,
    pub active: bool,
}

#[contractevent(topics = ["deposit"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultDeposited {
    #[topic]
    pub agent_id: u64,
    pub from: Address,
    pub amount: i128,
}

#[contractevent(topics = ["wdraw"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminWithdrawn {
    #[topic]
    pub to: Address,
    pub amount: i128,
}

#[contractevent(topics = ["x402_pay"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct X402PaymentSettled {
    #[topic]
    pub agent_id: u64,
    #[topic]
    pub merchant: Address,
    pub amount: i128,
    pub nonce: u64,
    pub resource_hash: BytesN<32>,
    pub tx_count: u64,
}

fn require_admin(env: &Env) -> Result<(), BellGuardError> {
    let admin: Address = env
        .storage()
        .instance()
        .get(&DataKey::Admin)
        .ok_or(BellGuardError::NotInitialized)?;
    admin.require_auth();
    Ok(())
}

fn get_token_address(env: &Env) -> Result<Address, BellGuardError> {
    env.storage()
        .instance()
        .get(&DataKey::Token)
        .ok_or(BellGuardError::NotInitialized)
}

fn extend_instance_ttl(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
}

fn extend_agent_ttl(env: &Env, agent_id: u64) {
    env.storage().persistent().extend_ttl(
        &DataKey::Agent(agent_id),
        PERSISTENT_TTL_THRESHOLD,
        PERSISTENT_TTL_EXTEND_TO,
    );
}

/// Builds the hardened 160-byte domain-separated x402 signed payload:
///   [0..32]    network_id (SHA-256 of Stellar network passphrase)
///   [32..64]   SHA-256(XDR(current_contract_address))
///   [64..96]   SHA-256(XDR(merchant))
///   [96..104]  agent_id (u64 big-endian)
///   [104..120] amount (i128 big-endian)
///   [120..128] nonce (u64 big-endian)
///   [128..160] resource_hash (32 bytes)
fn build_payment_message(
    env: &Env,
    contract_addr: &Address,
    merchant: &Address,
    agent_id: u64,
    amount: i128,
    nonce: u64,
    resource_hash: &BytesN<32>,
) -> Bytes {
    let network_id = env.ledger().network_id().to_array();
    let contract_hash = env
        .crypto()
        .sha256(&contract_addr.clone().to_xdr(env))
        .to_array();
    let merchant_hash = env
        .crypto()
        .sha256(&merchant.clone().to_xdr(env))
        .to_array();

    let mut payload = [0u8; 160];
    payload[0..32].copy_from_slice(&network_id);
    payload[32..64].copy_from_slice(&contract_hash);
    payload[64..96].copy_from_slice(&merchant_hash);
    payload[96..104].copy_from_slice(&agent_id.to_be_bytes());
    payload[104..120].copy_from_slice(&amount.to_be_bytes());
    payload[120..128].copy_from_slice(&nonce.to_be_bytes());
    payload[128..160].copy_from_slice(&resource_hash.to_array());

    Bytes::from_slice(env, &payload)
}

#[contract]
pub struct BellGuardVault;

#[contractimpl]
impl BellGuardVault {
    /// Initializes the vault with an administrator and a SEP-41 / SAC payment token.
    pub fn init(env: Env, admin: Address, payment_token: Address) -> Result<(), BellGuardError> {
        if env.storage().instance().has(&DataKey::Admin) {
            return Err(BellGuardError::AlreadyInitialized);
        }
        admin.require_auth();

        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage()
            .instance()
            .set(&DataKey::Token, &payment_token);
        env.storage()
            .instance()
            .set(&DataKey::TotalSettled, &0_i128);
        env.storage().instance().set(&DataKey::TxCount, &0_u64);
        extend_instance_ttl(&env);

        env.events().publish_event(&VaultInitialized {
            admin,
            payment_token,
        });
        Ok(())
    }

    /// Registers a new CAP-84 muxed sub-agent (`W...` ID) with an ML-DSA-44 public key and policy.
    pub fn register_agent(
        env: Env,
        agent_id: u64,
        pq_pubkey: BytesN<1312>,
        per_tx_limit: i128,
        daily_limit: i128,
        allowed_merchants: Vec<Address>,
    ) -> Result<(), BellGuardError> {
        require_admin(&env)?;

        let key = DataKey::Agent(agent_id);
        if env.storage().persistent().has(&key) {
            return Err(BellGuardError::AgentAlreadyExists);
        }
        if per_tx_limit <= 0 || daily_limit < per_tx_limit {
            return Err(BellGuardError::InvalidAmount);
        }

        let policy = AgentPolicy {
            agent_id,
            pq_pubkey,
            per_tx_limit,
            daily_limit,
            spent_today: 0,
            day_bucket: env.ledger().timestamp() / SECONDS_PER_DAY,
            nonce: 0,
            active: true,
            allowed_merchants,
        };
        env.storage().persistent().set(&key, &policy);
        extend_agent_ttl(&env, agent_id);
        extend_instance_ttl(&env);

        env.events().publish_event(&AgentRegistered {
            agent_id,
            per_tx_limit,
            daily_limit,
        });
        Ok(())
    }

    /// Updates an existing sub-agent's spend limits and merchant allowlist without resetting nonce or daily spend.
    pub fn update_agent_limits(
        env: Env,
        agent_id: u64,
        per_tx_limit: i128,
        daily_limit: i128,
        allowed_merchants: Vec<Address>,
    ) -> Result<(), BellGuardError> {
        require_admin(&env)?;

        if per_tx_limit <= 0 || daily_limit < per_tx_limit {
            return Err(BellGuardError::InvalidAmount);
        }

        let key = DataKey::Agent(agent_id);
        let mut policy: AgentPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(BellGuardError::AgentNotFound)?;

        policy.per_tx_limit = per_tx_limit;
        policy.daily_limit = daily_limit;
        policy.allowed_merchants = allowed_merchants;

        env.storage().persistent().set(&key, &policy);
        extend_agent_ttl(&env, agent_id);
        extend_instance_ttl(&env);

        env.events().publish_event(&AgentLimitsUpdated {
            agent_id,
            per_tx_limit,
            daily_limit,
        });
        Ok(())
    }

    /// Circuit breaker: pauses or resumes a sub-agent without moving vault liquidity.
    pub fn set_agent_active(env: Env, agent_id: u64, active: bool) -> Result<(), BellGuardError> {
        require_admin(&env)?;

        let key = DataKey::Agent(agent_id);
        let mut policy: AgentPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(BellGuardError::AgentNotFound)?;

        policy.active = active;
        env.storage().persistent().set(&key, &policy);
        extend_agent_ttl(&env, agent_id);
        extend_instance_ttl(&env);

        env.events()
            .publish_event(&AgentStatusChanged { agent_id, active });
        Ok(())
    }

    /// Funds the vault; accepts a CAP-84 `W...` MuxedAddress to route deposit attribution to `agent_id`.
    pub fn deposit(
        env: Env,
        from: Address,
        vault_muxed: MuxedAddress,
        amount: i128,
    ) -> Result<(), BellGuardError> {
        if amount <= 0 {
            return Err(BellGuardError::InvalidAmount);
        }
        if vault_muxed.address() != env.current_contract_address() {
            return Err(BellGuardError::WrongVaultTarget);
        }
        from.require_auth();

        let token_addr = get_token_address(&env)?;
        let token_client = token::TokenClient::new(&env, &token_addr);
        token_client.transfer(&from, &vault_muxed, &amount);
        extend_instance_ttl(&env);

        let routed_id = vault_muxed.id().unwrap_or(0);
        env.events().publish_event(&VaultDeposited {
            agent_id: routed_id,
            from,
            amount,
        });
        Ok(())
    }

    /// Allows the vault admin to withdraw pooled liquidity to a destination address.
    pub fn withdraw_admin(env: Env, to: Address, amount: i128) -> Result<(), BellGuardError> {
        if amount <= 0 {
            return Err(BellGuardError::InvalidAmount);
        }
        require_admin(&env)?;

        let token_addr = get_token_address(&env)?;
        let vault_addr = env.current_contract_address();
        let token_client = token::TokenClient::new(&env, &token_addr);
        if token_client.balance(&vault_addr) < amount {
            return Err(BellGuardError::InsufficientVaultBalance);
        }

        token_client.transfer(&vault_addr, &to, &amount);
        extend_instance_ttl(&env);

        env.events().publish_event(&AdminWithdrawn { to, amount });
        Ok(())
    }

    /// Settles an autonomous AI agent x402 payment:
    /// 1) Resolves `agent_id` from CAP-84 `W...` MuxedAddress
    /// 2) Enforces active status, strict monotonic nonce, per-tx limit, allowlist, and 24h rolling daily budget
    /// 3) Verifies NIST FIPS 204 ML-DSA-44 signature over the 160-byte domain-separated payload via Protocol 30 CAP-87
    /// 4) Updates state and executes SAC token transfer to the allowlisted merchant
    pub fn pay_x402(
        env: Env,
        agent_muxed: MuxedAddress,
        merchant: Address,
        amount: i128,
        nonce: u64,
        resource_hash: BytesN<32>,
        pq_signature: BytesN<2420>,
    ) -> Result<u64, BellGuardError> {
        if amount <= 0 {
            return Err(BellGuardError::InvalidAmount);
        }
        let vault_addr = env.current_contract_address();
        if agent_muxed.address() != vault_addr {
            return Err(BellGuardError::WrongVaultTarget);
        }
        let agent_id = agent_muxed
            .id()
            .ok_or(BellGuardError::MissingMuxedAgentId)?;

        let token_addr = get_token_address(&env)?;
        let key = DataKey::Agent(agent_id);
        let mut policy: AgentPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(BellGuardError::AgentNotFound)?;

        if !policy.active {
            return Err(BellGuardError::AgentPaused);
        }
        if nonce != policy.nonce {
            return Err(BellGuardError::InvalidNonce);
        }
        if amount > policy.per_tx_limit {
            return Err(BellGuardError::ExceedsPerTxLimit);
        }

        let mut allowed = false;
        for m in policy.allowed_merchants.iter() {
            if m == merchant {
                allowed = true;
                break;
            }
        }
        if !allowed {
            return Err(BellGuardError::MerchantNotAllowed);
        }

        let current_day = env.ledger().timestamp() / SECONDS_PER_DAY;
        if current_day > policy.day_bucket {
            policy.day_bucket = current_day;
            policy.spent_today = 0;
        }
        let new_spent = policy
            .spent_today
            .checked_add(amount)
            .ok_or(BellGuardError::ExceedsDailyLimit)?;
        if new_spent > policy.daily_limit {
            return Err(BellGuardError::ExceedsDailyLimit);
        }

        let token_client = token::TokenClient::new(&env, &token_addr);
        if token_client.balance(&vault_addr) < amount {
            return Err(BellGuardError::InsufficientVaultBalance);
        }

        let msg = build_payment_message(
            &env,
            &vault_addr,
            &merchant,
            agent_id,
            amount,
            nonce,
            &resource_hash,
        );
        let ctx = Bytes::from_slice(&env, MLDSA_CONTEXT);

        // Protocol 30 CAP-87 native post-quantum verification (panics & reverts on invalid signature)
        env.crypto()
            .ml_dsa_44_verify(&policy.pq_pubkey, &msg, &pq_signature, &ctx);

        // Effects before external token interaction
        policy.spent_today = new_spent;
        policy.nonce = nonce.checked_add(1).ok_or(BellGuardError::Overflow)?;
        env.storage().persistent().set(&key, &policy);
        extend_agent_ttl(&env, agent_id);

        let total: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalSettled)
            .unwrap_or(0);
        let new_total = total.checked_add(amount).ok_or(BellGuardError::Overflow)?;
        let prev_count: u64 = env
            .storage()
            .instance()
            .get(&DataKey::TxCount)
            .unwrap_or(0_u64);
        let tx_count = prev_count.checked_add(1).ok_or(BellGuardError::Overflow)?;
        env.storage()
            .instance()
            .set(&DataKey::TotalSettled, &new_total);
        env.storage().instance().set(&DataKey::TxCount, &tx_count);
        extend_instance_ttl(&env);

        // Interaction: settle directly to the allowlisted merchant
        token_client.transfer(&vault_addr, &merchant, &amount);

        env.events().publish_event(&X402PaymentSettled {
            agent_id,
            merchant,
            amount,
            nonce,
            resource_hash,
            tx_count,
        });
        Ok(tx_count)
    }

    /// Returns the stored policy state for a CAP-84 sub-agent ID.
    pub fn get_agent(env: Env, agent_id: u64) -> Option<AgentPolicy> {
        env.storage().persistent().get(&DataKey::Agent(agent_id))
    }

    /// Returns `(total_settled_amount, settled_tx_count)`.
    pub fn get_stats(env: Env) -> (i128, u64) {
        let total: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalSettled)
            .unwrap_or(0);
        let count: u64 = env
            .storage()
            .instance()
            .get(&DataKey::TxCount)
            .unwrap_or(0);
        (total, count)
    }

    /// Returns the live payment-token balance held by the vault contract.
    pub fn get_vault_balance(env: Env) -> Result<i128, BellGuardError> {
        let token_addr = get_token_address(&env)?;
        Ok(token::TokenClient::new(&env, &token_addr).balance(&env.current_contract_address()))
    }
}

#[cfg(test)]
mod test;
