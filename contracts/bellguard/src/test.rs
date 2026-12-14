extern crate std;

use crate::{BellGuardError, BellGuardVault, BellGuardVaultClient, MLDSA_CONTEXT};
use ml_dsa::{MlDsa44, SigningKey};
use soroban_sdk::{
    testutils::{Address as _, Ledger as _, MuxedAddress as _},
    token::{StellarAssetClient, TokenClient},
    vec,
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, MuxedAddress,
};
use std::string::ToString;

const ONE_XLM: i128 = 10_000_000;
const DAY_SECONDS: u64 = 86_400;
const BASE_TIMESTAMP: u64 = 1_765_000_000;
const AGENT_ID: u64 = 1001;

struct TestContext {
    env: Env,
    admin: Address,
    merchant: Address,
    other_merchant: Address,
    token_id: Address,
    contract_id: Address,
    agent_muxed: MuxedAddress,
    agent_seed: u8,
}

impl TestContext {
    fn setup(per_tx_limit: i128, daily_limit: i128, initial_deposit: i128) -> Self {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(BASE_TIMESTAMP);
        env.ledger().set_sequence_number(1_000);

        let token_admin = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(token_admin);
        let token_id = sac.address();

        let admin = Address::generate(&env);
        let merchant = Address::generate(&env);
        let other_merchant = Address::generate(&env);

        StellarAssetClient::new(&env, &token_id).mint(&admin, &(initial_deposit * 2));

        let contract_id = env.register(BellGuardVault, ());
        let client = BellGuardVaultClient::new(&env, &contract_id);
        client.init(&admin, &token_id);

        let agent_muxed = MuxedAddress::new(&contract_id, AGENT_ID);
        let agent_seed: u8 = 42;
        let pq_pubkey = derive_pubkey(&env, agent_seed);

        client.register_agent(
            &AGENT_ID,
            &pq_pubkey,
            &per_tx_limit,
            &daily_limit,
            &vec![&env, merchant.clone()],
        );

        client.deposit(&admin, &agent_muxed, &initial_deposit);

        Self {
            env,
            admin,
            merchant,
            other_merchant,
            token_id,
            contract_id,
            agent_muxed,
            agent_seed,
        }
    }

    fn client(&self) -> BellGuardVaultClient<'_> {
        BellGuardVaultClient::new(&self.env, &self.contract_id)
    }

    fn token(&self) -> TokenClient<'_> {
        TokenClient::new(&self.env, &self.token_id)
    }

    fn sign_payment(
        &self,
        merchant: &Address,
        agent_id: u64,
        amount: i128,
        nonce: u64,
        resource_hash: &BytesN<32>,
    ) -> BytesN<2420> {
        sign_payload(
            &self.env,
            self.agent_seed,
            &self.contract_id,
            merchant,
            agent_id,
            amount,
            nonce,
            resource_hash,
        )
    }
}

fn derive_pubkey(env: &Env, seed: u8) -> BytesN<1312> {
    let sk = SigningKey::<MlDsa44>::from_seed(&[seed; 32].into());
    let vk = sk.expanded_key().verifying_key().encode();
    Bytes::from_slice(env, &vk).try_into().unwrap()
}

fn build_160b_payload(
    env: &Env,
    contract_id: &Address,
    merchant: &Address,
    agent_id: u64,
    amount: i128,
    nonce: u64,
    resource_hash: &BytesN<32>,
) -> [u8; 160] {
    let network_id = env.ledger().network_id().to_array();
    let contract_hash = env
        .crypto()
        .sha256(&contract_id.clone().to_xdr(env))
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
    payload
}

#[allow(clippy::too_many_arguments)]
fn sign_payload(
    env: &Env,
    seed: u8,
    contract_id: &Address,
    merchant: &Address,
    agent_id: u64,
    amount: i128,
    nonce: u64,
    resource_hash: &BytesN<32>,
) -> BytesN<2420> {
    let payload = build_160b_payload(
        env,
        contract_id,
        merchant,
        agent_id,
        amount,
        nonce,
        resource_hash,
    );
    let sk = SigningKey::<MlDsa44>::from_seed(&[seed; 32].into());
    let sig = sk
        .expanded_key()
        .sign_deterministic(&payload, MLDSA_CONTEXT)
        .unwrap();
    Bytes::from_slice(env, &sig.encode()).try_into().unwrap()
}

fn resource_hash(env: &Env, tag: u8) -> BytesN<32> {
    BytesN::from_array(env, &[tag; 32])
}

/// Case 1: Valid CAP-87 ML-DSA-44 payment via CAP-84 `W...` muxed address increments nonce,
/// transfers SAC tokens to merchant, updates vault balance and global stats.
#[test]
fn test_01_valid_payment_and_nonce_increment() {
    let ctx = TestContext::setup(5 * ONE_XLM, 15 * ONE_XLM, 50 * ONE_XLM);
    let client = ctx.client();
    let token = ctx.token();

    assert!(ctx.agent_muxed.to_strkey().to_string().starts_with('W'));
    assert_eq!(
        client.try_init(&ctx.admin, &ctx.token_id),
        Err(Ok(BellGuardError::AlreadyInitialized))
    );
    assert_eq!(client.get_vault_balance(), 50 * ONE_XLM);

    let res = resource_hash(&ctx.env, 0xA1);
    let amount = 3 * ONE_XLM;
    let sig = ctx.sign_payment(&ctx.merchant, AGENT_ID, amount, 0, &res);

    let tx_count = client.pay_x402(&ctx.agent_muxed, &ctx.merchant, &amount, &0, &res, &sig);
    assert_eq!(tx_count, 1);

    let policy = client.get_agent(&AGENT_ID).unwrap();
    assert_eq!(policy.nonce, 1);
    assert_eq!(policy.spent_today, amount);
    assert_eq!(client.get_stats(), (amount, 1));
    assert_eq!(client.get_vault_balance(), 47 * ONE_XLM);
    assert_eq!(token.balance(&ctx.merchant), amount);
}

/// Case 2: Replaying a spent nonce (or skipping ahead) fails with `InvalidNonce`.
#[test]
fn test_02_replay_nonce_fails() {
    let ctx = TestContext::setup(5 * ONE_XLM, 15 * ONE_XLM, 50 * ONE_XLM);
    let client = ctx.client();

    let res = resource_hash(&ctx.env, 0xB2);
    let amount = 2 * ONE_XLM;
    let sig0 = ctx.sign_payment(&ctx.merchant, AGENT_ID, amount, 0, &res);

    assert_eq!(
        client.pay_x402(&ctx.agent_muxed, &ctx.merchant, &amount, &0, &res, &sig0),
        1
    );

    // Exact replay of nonce 0 must be rejected before spending again
    let replay_res = client.try_pay_x402(&ctx.agent_muxed, &ctx.merchant, &amount, &0, &res, &sig0);
    assert_eq!(replay_res, Err(Ok(BellGuardError::InvalidNonce)));

    // Out-of-order nonce (5 instead of expected 1) must also be rejected
    let sig5 = ctx.sign_payment(&ctx.merchant, AGENT_ID, amount, 5, &res);
    let future_res = client.try_pay_x402(&ctx.agent_muxed, &ctx.merchant, &amount, &5, &res, &sig5);
    assert_eq!(future_res, Err(Ok(BellGuardError::InvalidNonce)));

    assert_eq!(client.get_agent(&AGENT_ID).unwrap().nonce, 1);
}

/// Case 3: Payment exceeding `per_tx_limit` is rejected with `ExceedsPerTxLimit`.
#[test]
fn test_03_over_per_tx_limit_fails() {
    let ctx = TestContext::setup(5 * ONE_XLM, 20 * ONE_XLM, 50 * ONE_XLM);
    let client = ctx.client();

    let res = resource_hash(&ctx.env, 0xC3);
    let over_amount = 5 * ONE_XLM + 1;
    let sig = ctx.sign_payment(&ctx.merchant, AGENT_ID, over_amount, 0, &res);

    let err = client.try_pay_x402(
        &ctx.agent_muxed,
        &ctx.merchant,
        &over_amount,
        &0,
        &res,
        &sig,
    );
    assert_eq!(err, Err(Ok(BellGuardError::ExceedsPerTxLimit)));
    assert_eq!(client.get_vault_balance(), 50 * ONE_XLM);
    assert_eq!(client.get_agent(&AGENT_ID).unwrap().nonce, 0);
}

/// Case 4: Exceeding `daily_limit` fails on the same day bucket, then succeeds after +86,400s rollover.
#[test]
fn test_04_over_daily_limit_fails_and_day_rollover_passes() {
    let ctx = TestContext::setup(6 * ONE_XLM, 10 * ONE_XLM, 50 * ONE_XLM);
    let client = ctx.client();

    let res1 = resource_hash(&ctx.env, 0xD1);
    let sig0 = ctx.sign_payment(&ctx.merchant, AGENT_ID, 6 * ONE_XLM, 0, &res1);
    assert_eq!(
        client.pay_x402(
            &ctx.agent_muxed,
            &ctx.merchant,
            &(6 * ONE_XLM),
            &0,
            &res1,
            &sig0
        ),
        1
    );

    // Second 5 XLM tx pushes daily total to 11 XLM > 10 XLM daily_limit
    let res2 = resource_hash(&ctx.env, 0xD2);
    let sig1 = ctx.sign_payment(&ctx.merchant, AGENT_ID, 5 * ONE_XLM, 1, &res2);
    let err = client.try_pay_x402(
        &ctx.agent_muxed,
        &ctx.merchant,
        &(5 * ONE_XLM),
        &1,
        &res2,
        &sig1,
    );
    assert_eq!(err, Err(Ok(BellGuardError::ExceedsDailyLimit)));

    // Advance ledger timestamp by 86,400 seconds => next UTC day bucket resets `spent_today`
    ctx.env.ledger().set_timestamp(BASE_TIMESTAMP + DAY_SECONDS);

    let tx_count = client.pay_x402(
        &ctx.agent_muxed,
        &ctx.merchant,
        &(5 * ONE_XLM),
        &1,
        &res2,
        &sig1,
    );
    assert_eq!(tx_count, 2);

    let policy = client.get_agent(&AGENT_ID).unwrap();
    assert_eq!(policy.nonce, 2);
    assert_eq!(policy.spent_today, 5 * ONE_XLM);
    assert_eq!(policy.day_bucket, (BASE_TIMESTAMP + DAY_SECONDS) / DAY_SECONDS);
    assert_eq!(client.get_stats(), (11 * ONE_XLM, 2));
}

/// Case 5: Payment targeting an unlisted merchant is rejected with `MerchantNotAllowed`.
#[test]
fn test_05_unlisted_merchant_fails() {
    let ctx = TestContext::setup(5 * ONE_XLM, 15 * ONE_XLM, 50 * ONE_XLM);
    let client = ctx.client();

    let res = resource_hash(&ctx.env, 0xE5);
    let amount = 2 * ONE_XLM;
    let sig = ctx.sign_payment(&ctx.other_merchant, AGENT_ID, amount, 0, &res);

    let err = client.try_pay_x402(
        &ctx.agent_muxed,
        &ctx.other_merchant,
        &amount,
        &0,
        &res,
        &sig,
    );
    assert_eq!(err, Err(Ok(BellGuardError::MerchantNotAllowed)));
    assert_eq!(ctx.token().balance(&ctx.other_merchant), 0);
}

/// Case 6: Paused sub-agent is rejected with `AgentPaused`, and resumes cleanly when re-enabled.
#[test]
fn test_06_paused_agent_fails_then_resumes() {
    let ctx = TestContext::setup(5 * ONE_XLM, 15 * ONE_XLM, 50 * ONE_XLM);
    let client = ctx.client();

    client.set_agent_active(&AGENT_ID, &false);
    assert!(!client.get_agent(&AGENT_ID).unwrap().active);

    let res = resource_hash(&ctx.env, 0xF6);
    let amount = 2 * ONE_XLM;
    let sig = ctx.sign_payment(&ctx.merchant, AGENT_ID, amount, 0, &res);

    let err = client.try_pay_x402(&ctx.agent_muxed, &ctx.merchant, &amount, &0, &res, &sig);
    assert_eq!(err, Err(Ok(BellGuardError::AgentPaused)));

    // Re-activate agent without moving vault funds
    client.set_agent_active(&AGENT_ID, &true);
    let tx_count = client.pay_x402(&ctx.agent_muxed, &ctx.merchant, &amount, &0, &res, &sig);
    assert_eq!(tx_count, 1);
}

/// Case 7: Flipping a single bit in the 2420-byte ML-DSA-44 signature triggers CAP-87 host panic.
#[test]
#[should_panic(expected = "Error(Crypto, InvalidInput)")]
fn test_07_tampered_ml_dsa_44_signature_panics() {
    let ctx = TestContext::setup(5 * ONE_XLM, 15 * ONE_XLM, 50 * ONE_XLM);
    let client = ctx.client();

    let res = resource_hash(&ctx.env, 0x77);
    let amount = 2 * ONE_XLM;
    let valid_sig = ctx.sign_payment(&ctx.merchant, AGENT_ID, amount, 0, &res);

    let mut tampered = valid_sig.to_array();
    tampered[123] ^= 0x01;
    let bad_sig = BytesN::from_array(&ctx.env, &tampered);

    let _ = client.pay_x402(&ctx.agent_muxed, &ctx.merchant, &amount, &0, &res, &bad_sig);
}

/// Case 8: Admin withdrawal transfers pooled funds and guards against over-withdrawal.
#[test]
fn test_08_admin_withdraw() {
    let ctx = TestContext::setup(5 * ONE_XLM, 15 * ONE_XLM, 50 * ONE_XLM);
    let client = ctx.client();
    let token = ctx.token();

    let treasury = Address::generate(&ctx.env);
    client.withdraw_admin(&treasury, &(20 * ONE_XLM));

    assert_eq!(token.balance(&treasury), 20 * ONE_XLM);
    assert_eq!(client.get_vault_balance(), 30 * ONE_XLM);

    // Attempting to withdraw more than remaining vault liquidity fails cleanly
    let over = client.try_withdraw_admin(&treasury, &(30 * ONE_XLM + 1));
    assert_eq!(over, Err(Ok(BellGuardError::InsufficientVaultBalance)));
    assert_eq!(client.get_vault_balance(), 30 * ONE_XLM);
}

/// Case 9 (Domain Separation): Signature bound to `merchant` cannot be redirected to `other_merchant`,
/// even when both merchants are allowlisted.
#[test]
#[should_panic(expected = "Error(Crypto, InvalidInput)")]
fn test_09_merchant_redirection_attack_panics() {
    let ctx = TestContext::setup(5 * ONE_XLM, 15 * ONE_XLM, 50 * ONE_XLM);
    let client = ctx.client();

    // Allowlist both merchants so the attack reaches CAP-87 verification
    client.update_agent_limits(
        &AGENT_ID,
        &(5 * ONE_XLM),
        &(15 * ONE_XLM),
        &vec![&ctx.env, ctx.merchant.clone(), ctx.other_merchant.clone()],
    );

    let res = resource_hash(&ctx.env, 0x99);
    let amount = 2 * ONE_XLM;
    // Agent signed for `ctx.merchant`
    let sig_for_merchant_a = ctx.sign_payment(&ctx.merchant, AGENT_ID, amount, 0, &res);

    // Relayer tries redirecting payment to `ctx.other_merchant` => fails 160B domain separation!
    let _ = client.pay_x402(
        &ctx.agent_muxed,
        &ctx.other_merchant,
        &amount,
        &0,
        &res,
        &sig_for_merchant_a,
    );
}

/// Case 10 (Hardening): Duplicate agent registration is rejected (prevents nonce reset),
/// `update_agent_limits` preserves nonce/spend, and unmuxed/wrong-target addresses fail cleanly.
#[test]
fn test_10_update_limits_preserves_nonce_and_muxed_guards() {
    let ctx = TestContext::setup(5 * ONE_XLM, 15 * ONE_XLM, 50 * ONE_XLM);
    let client = ctx.client();

    // Duplicate registration must fail
    let dup = client.try_register_agent(
        &AGENT_ID,
        &derive_pubkey(&ctx.env, 99),
        &(5 * ONE_XLM),
        &(15 * ONE_XLM),
        &vec![&ctx.env, ctx.merchant.clone()],
    );
    assert_eq!(dup, Err(Ok(BellGuardError::AgentAlreadyExists)));

    // Unmuxed C... contract address rejected with MissingMuxedAgentId
    let res = resource_hash(&ctx.env, 0x55);
    let sig0 = ctx.sign_payment(&ctx.merchant, AGENT_ID, 2 * ONE_XLM, 0, &res);
    let unmuxed: MuxedAddress = ctx.contract_id.clone().into();
    assert_eq!(
        client.try_pay_x402(&unmuxed, &ctx.merchant, &(2 * ONE_XLM), &0, &res, &sig0),
        Err(Ok(BellGuardError::MissingMuxedAgentId))
    );

    // Wrong contract address rejected with WrongVaultTarget
    let other_vault = MuxedAddress::new(&Address::generate(&ctx.env), AGENT_ID);
    assert_eq!(
        client.try_pay_x402(&other_vault, &ctx.merchant, &(2 * ONE_XLM), &0, &res, &sig0),
        Err(Ok(BellGuardError::WrongVaultTarget))
    );

    // Execute 1 payment, then raise limits & add other_merchant — nonce & spent_today stay intact
    assert_eq!(
        client.pay_x402(
            &ctx.agent_muxed,
            &ctx.merchant,
            &(2 * ONE_XLM),
            &0,
            &res,
            &sig0
        ),
        1
    );
    client.update_agent_limits(
        &AGENT_ID,
        &(10 * ONE_XLM),
        &(25 * ONE_XLM),
        &vec![&ctx.env, ctx.merchant.clone(), ctx.other_merchant.clone()],
    );

    let updated = client.get_agent(&AGENT_ID).unwrap();
    assert_eq!(updated.nonce, 1);
    assert_eq!(updated.spent_today, 2 * ONE_XLM);
    assert_eq!(updated.per_tx_limit, 10 * ONE_XLM);
    assert_eq!(updated.daily_limit, 25 * ONE_XLM);

    // Pay 8 XLM to newly allowlisted other_merchant at nonce 1
    let res2 = resource_hash(&ctx.env, 0x56);
    let sig1 = ctx.sign_payment(&ctx.other_merchant, AGENT_ID, 8 * ONE_XLM, 1, &res2);
    assert_eq!(
        client.pay_x402(
            &ctx.agent_muxed,
            &ctx.other_merchant,
            &(8 * ONE_XLM),
            &1,
            &res2,
            &sig1
        ),
        2
    );
    assert_eq!(ctx.token().balance(&ctx.other_merchant), 8 * ONE_XLM);
}
