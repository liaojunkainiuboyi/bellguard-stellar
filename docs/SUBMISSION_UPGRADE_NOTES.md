# BellGuard — DoraHacks BUIDL Submission Copy & Judge Walkthrough

> Ready-to-paste submission summary and verification notes for **Stellar Hacks: Full Orbit** ($10,000 XLM Prize Pool).

---

## 1. BUIDL Title & One-Line Tagline

**Title:** BellGuard — Post-Quantum (`CAP-87`) + Multiplexed (`CAP-84`) AI Agent Policy Vault & x402 Facilitator on Stellar Protocol 30

**One-Line Pitch:** One shared Soroban Protocol 30 treasury that scales to $2^{64}$ virtual AI sub-agents via `CAP-84` `W...` muxed addresses and enforces on-chain spend guardrails + native `CAP-87` NIST FIPS 204 `ML-DSA-44` post-quantum authorization for autonomous `HTTP 402 (x402)` API settlement.

---

## 2. Primary Judge Links

- **Live Interactive Console (GitHub Pages — Zero Install):** https://liaojunkainiuboyi.github.io/bellguard-stellar/
- **GitHub Repository:** https://github.com/liaojunkainiuboyi/bellguard-stellar
- **Architecture Diagram:** [`docs/architecture.svg`](./architecture.svg)
- **x402 160-Byte Payload & Defense Flow Diagram:** [`docs/x402-flow.svg`](./x402-flow.svg)
- **Protocol 30 WASM CI Build & Rust Unit Tests (`10/10` Passed):** https://github.com/liaojunkainiuboyi/bellguard-stellar/actions/runs/49232706534

---

## 3. Ready-to-Paste DoraHacks BUIDL Description

### The Problem
Autonomous AI agent fleets buying metered data, compute, and intelligence APIs over **HTTP 402 (`x402`)** face three institutional blockers in 2026:
1. **Treasury Drain Risk:** Giving an LLM agent a raw Ed25519 private key means a single prompt injection or runaway loop can empty the wallet.
2. **Smart-Wallet Sprawl:** Deploying, funding, and managing an individual smart-contract wallet for every ephemeral sub-agent breaks down at hundreds or thousands of micro-agents.
3. **Post-Quantum Mandate:** High-value treasury rails built today need native **NIST FIPS 204 post-quantum signature verification** rather than classical-only keys.

### How BellGuard Solves It on Stellar Protocol 30 ("Bell")
**BellGuard** consolidates an entire enterprise AI fleet inside **one** audited Soroban Protocol 30 (`soroban-sdk v30.0.0`) policy vault contract (`CD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AWFB`):

1. **`CAP-84` Muxed Contract Sub-Agent Routing (`W...`):**
   Encodes each AI sub-agent as a virtual `MuxedAddress` (`C...` base vault + `u64 agent_id`, e.g. `#101 Research Bot` and `#102 Data Fetcher`). Up to $2^{64}$ isolated sub-agents share pooled XLM liquidity with zero per-agent contract deployments.
2. **`CAP-87` Native Post-Quantum `ML-DSA-44` Verification:**
   Every `pay_x402` invocation verifies a `2,420-byte` NIST FIPS 204 `ML-DSA-44` signature (`1,312-byte` verifying key, context `"bellguard-p30-v1"`) directly inside the Soroban host via `env.crypto().ml_dsa_44_verify()`. Flipping even 1 bit in the signature triggers an immediate Soroban host verification panic and rolls back the transaction.
3. **Hardened 160-Byte Domain-Separated Signing Payload:**
   Binds `[0..32] network_id`, `[32..64] vault_hash`, `[64..96] merchant_hash`, `[96..104] agent_id`, `[104..120] amount`, `[120..128] nonce`, and `[128..160] resource_hash` so signatures cannot be replayed across networks, vaults, merchants, or API endpoints.
4. **Deterministic On-Chain Policy Guardrails & Native XLM SAC Settlement:**
   Enforces per-transaction spend caps (`ExceedsPerTxLimit #6`), rolling 24-hour daily budgets (`ExceedsDailyLimit #7`), strict merchant allowlists (`MerchantNotAllowed #5`), monotonic replay nonces (`InvalidNonce #9`), and an instant per-agent emergency circuit breaker (`AgentPaused #4`) before settling Native XLM SAC (`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`) and emitting an on-chain `x402_pay` receipt event.

---

## 4. Live Stellar Testnet Protocol 30 On-Chain Proofs

| Proof Artifact | Identifier / On-Chain Hash | Stellar Expert Testnet Link |
|---|---|---|
| **BellGuard Vault Contract (`C...`)** | `CD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AWFB` | [Inspect Contract](https://stellar.expert/explorer/testnet/contract/CD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AWFB) |
| **Native XLM SAC Token** | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` | [Inspect XLM SAC](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC) |
| **Agent `#101` (`Research Bot`) `CAP-84`** | `WD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AAAAAAAAAAAAMWWBC` | `2 XLM` / tx · `10 XLM` / day · `1,312 B` ML-DSA-44 PK |
| **Agent `#102` (`Data Fetcher`) `CAP-84`** | `WD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AAAAAAAAAAAAM3HSC` | `1 XLM` / tx · `5 XLM` / day · `1,312 B` ML-DSA-44 PK |
| **Protocol 30 WASM Upload (`13,166 B`)** | `c001b46d8ef029b38b65357173bbae6bf8531f86d34d59d54d676a916ecec1b4` | [Ledger `#6241759`](https://stellar.expert/explorer/testnet/tx/c001b46d8ef029b38b65357173bbae6bf8531f86d34d59d54d676a916ecec1b4) |
| **Vault Contract Deploy** | `470ad828d45e270f6325281bda4030b6545a8837e720187bc9b81ea4107add00` | [Ledger `#6241760`](https://stellar.expert/explorer/testnet/tx/470ad828d45e270f6325281bda4030b6545a8837e720187bc9b81ea4107add00) |
| **Vault `init` + `200 XLM` `CAP-84` Deposit** | `e1af2f92...bd2e0735` · `5d1f9e7c...2a0dbd1c` | [Init Tx](https://stellar.expert/explorer/testnet/tx/e1af2f92c2d281ddc4f876c91edda859f3dbe2e293e0ca4263d667b9bd2e0735) · [200 XLM Deposit Tx](https://stellar.expert/explorer/testnet/tx/5d1f9e7ca5f044c41fcd160b4991cc43576c61e59a2a6c4e0413e8582a0dbd1c) |
| **Register Sub-Agents `#101` & `#102`** | `872f1ee1...29c396f1` · `ceaffa30...283d14b5` | [Agent `#101` Tx](https://stellar.expert/explorer/testnet/tx/872f1ee1432caf9a1d1d85858d8f8c36672f6d76a7ec0158a7a931fe29c396f1) · [Agent `#102` Tx](https://stellar.expert/explorer/testnet/tx/ceaffa3014cfd7044c3134d4b11aac9f1958ecd296598f64b87fb7ed283d14b5) |
| **Live `CAP-87` `ML-DSA-44` `pay_x402` Settlement** | `8cf11aed05734bbe5e9f934f52bd90897ff3ac7ff82126f5d5815e33a14d15f7` | [Inspect `0.5 XLM` PQ Settlement](https://stellar.expert/explorer/testnet/tx/8cf11aed05734bbe5e9f934f52bd90897ff3ac7ff82126f5d5815e33a14d15f7) |
| **Live Circuit-Breaker Toggle (`set_agent_active`)** | `e17ec704bf9f1eff90a38bfdbaf9c3e73fcb74fb811ff12b9cbb24de8683f13f` | [Inspect Circuit-Breaker Tx](https://stellar.expert/explorer/testnet/tx/e17ec704bf9f1eff90a38bfdbaf9c3e73fcb74fb811ff12b9cbb24de8683f13f) |

---

## 5. 60-Second Judge Walkthrough Checklist

### Option A — Instant Browser Walkthrough (0 Seconds Setup)
1. **Open the Live Console:** Visit **https://liaojunkainiuboyi.github.io/bellguard-stellar/**.
2. **Verify Live Protocol 30 Telemetry (15s):** Confirm live read-only Soroban Testnet RPC state loads directly from `CD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AWFB` — showing the live vault XLM balance, settled transaction count, and both `CAP-84` `W...` virtual sub-agents (`#101 Research Bot` & `#102 Data Fetcher`) with their `1,312-byte` `ML-DSA-44` key fingerprints.
3. **Run Valid Post-Quantum `x402` Settlement (15s):** Click **Run Valid Post-Quantum x402 Payment** to execute real in-browser NIST FIPS 204 `ML-DSA-44` (`2,420 B`) signing over the `160-byte` domain-separated payload and inspect the unlocked `HTTP 200` intelligence payload + verified Testnet proof link (`8cf11aed...15f7`).
4. **Trigger Deterministic Guardrail & Quantum Defenses (20s):**
   - Click **Exceed Per-Tx Limit** -> rejected deterministically with `ExceedsPerTxLimit (#6)`.
   - Click **Unauthorized Merchant** -> rejected deterministically with `MerchantNotAllowed (#5)`.
   - Click **Tampered 1-Byte ML-DSA-44 Signature** -> rejected by `CAP-87` `ml_dsa_44_verify` verification failure.
5. **Test Emergency Circuit Breaker (10s):** Toggle **Pause Circuit Breaker** on an agent and re-run a valid payment -> blocked immediately with `AgentPaused (#4)` and zero vault funds moved.

### Option B — Optional Local CLI & Live RPC Verification
```bash
git clone https://github.com/liaojunkainiuboyi/bellguard-stellar.git
cd bellguard-stellar
npm install
node scripts/verify-pages.mjs   # Verifies zero leaked keys, SVG validity & live Testnet P30 contract state
npm run test:crypto             # Cross-verifies 160B payload, CAP-84 W... encoding & ML-DSA-44 vector
npm run demo                    # Launches local x402 facilitator & dashboard at http://localhost:3000
```
