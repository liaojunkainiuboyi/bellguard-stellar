# BellGuard

**Post-Quantum (`CAP-87` ML-DSA-44) + Multiplexed (`CAP-84` `W...`) AI Agent Policy Vault & x402 Facilitator on Stellar Protocol 30 ("Bell")**

> Built for **Stellar Hacks: Full Orbit** — combining native **NIST FIPS 204 ML-DSA-44** on-chain signature verification (`CAP-87`), **million-address muxed contract routing** (`CAP-84`), and programmable **AI agent spend guardrails** for autonomous **HTTP 402 (x402)** API settlement.

[![Live Interactive Playground](https://img.shields.io/badge/Live%20Playground-GitHub%20Pages%20%E2%86%92-10b981?style=for-the-badge)](https://liaojunkainiuboyi.github.io/bellguard-stellar/)
[![Build & Test Soroban P30](https://github.com/liaojunkainiuboyi/bellguard-stellar/actions/workflows/build-soroban.yml/badge.svg)](https://github.com/liaojunkainiuboyi/bellguard-stellar/actions/workflows/build-soroban.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Stellar Protocol](https://img.shields.io/badge/Stellar-Protocol%2030%20(Bell)-38bdf8.svg)](https://developers.stellar.org/)
[![Post-Quantum](https://img.shields.io/badge/CAP--87-ML--DSA--44%20(FIPS%20204)-a78bfa.svg)](https://csrc.nist.gov/pubs/fips/204/final)
[![CAP-84](https://img.shields.io/badge/CAP--84-Muxed%20W...%20Addresses-38bdf8.svg)](https://github.com/stellar/stellar-protocol)

> **Try BellGuard Live in Your Browser (Zero Install):** [**https://liaojunkainiuboyi.github.io/bellguard-stellar/**](https://liaojunkainiuboyi.github.io/bellguard-stellar/)
> Connects directly from your browser to live **Stellar Protocol 30 Testnet RPC** (`CD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AWFB`) for real-time vault balance, CAP-84 `W...` agent policies, and live on-chain transaction proofs — paired with a real in-browser **NIST FIPS 204 `ML-DSA-44`** (`@noble/post-quantum@0.8.0`) signing, tamper-rejection, and CAP-84 `W...` encoder/decoder sandbox.

---

## Why BellGuard? (Market Fit)

In 2026, teams deploying fleets of autonomous AI agents (research bots, data fetchers, market scanners) to purchase metered APIs via **HTTP 402 (x402)** hit three production blockers:

1. **Unbounded Key Risk**: Handing an LLM agent a raw Ed25519 private key turns any prompt injection or loop bug into a full treasury drain.
2. **Per-Agent Contract Sprawl**: Deploying and funding an individual smart wallet contract for every ephemeral sub-agent does not scale to 1,000+ micro-agents.
3. **Quantum Longevity**: Institutional treasury infrastructure built today requires **NIST FIPS 204 post-quantum authorization** rather than classical-only signatures.

**BellGuard** solves all three inside **one audited Soroban Protocol 30 vault contract**:
- One shared XLM/SAC treasury routes unlimited virtual AI sub-agents via **CAP-84 `W...` Muxed Contract Addresses** (`u64 agent_id`).
- Every autonomous x402 payment must carry a valid **CAP-87 NIST FIPS 204 ML-DSA-44** post-quantum signature (`2,420 bytes`) verified natively by the Soroban host function `env.crypto().ml_dsa_44_verify()`.
- On-chain policy invariants enforce **per-transaction limits**, **rolling 24-hour daily caps**, **strict merchant whitelists**, **monotonic replay-protection nonces**, and an **instant per-agent circuit breaker** — all without moving master vault funds.

---

## Architecture Overview

![BellGuard 3-Tier Architecture — CAP-87 ML-DSA-44 + CAP-84 Muxed Vault on Stellar Protocol 30](./docs/architecture.svg)

### x402 Settlement & Deterministic Defense Flows

![BellGuard 160-Byte Signing Payload and Deterministic Defense Flows](./docs/x402-flow.svg)

<details>
<summary>ASCII Architecture Diagram (Plain Text)</summary>

```text
+------------------------------------------------------------------------------+
|  BellGuard Interactive Web Dashboard (apps/web — Zero-Build-Step Dark UI)   |
|  - Live Mode Telemetry (TESTNET LIVE · Protocol 30 vs LOCAL SIM)             |
|  - CAP-84 W... Agent Cards (Spend Bars, Nonces, Circuit-Breaker Toggle)      |
|  - 4 One-Click Scenarios + Live Audit Receipt Stream + Stellar Expert Links  |
+--------------------------------------+---------------------------------------+
                                       | HTTP / JSON (http://localhost:3000)
                                       v
+------------------------------------------------------------------------------+
|  BellGuard Server & x402 Facilitator (scripts/server.mjs — Node.js v22+)     |
|                                                                              |
|  [Paid Tool API: /api/x402/intel] <----(1) HTTP 402 Payment Challenge----+   |
|               |                                                          |   |
|               | (4) Verify On-Chain Tx Receipt & Unlock Intel Payload    |   |
|               v                                                          |   |
|  [Autonomous AI Agent Runtime] ------------------------------------------+   |
|    - @noble/post-quantum@0.8.0   -> NIST FIPS 204 ML-DSA-44 Sign (2,420 B)   |
|    - @stellar/stellar-sdk@17.5.0 -> CAP-84 Muxed W... Address + Soroban RPC  |
|    - 160-Byte Domain-Separated Payload (Context: "bellguard-p30-v1")         |
+--------------------------------------+---------------------------------------+
                                       | Soroban RPC (Protocol 30)
                                       | https://soroban-testnet.stellar.org
                                       v
+------------------------------------------------------------------------------+
|  BellGuardVault Soroban Contract (contracts/bellguard/src/lib.rs · v30.0.0)  |
|                                                                              |
|  1. CAP-84 Routing:  Parse MuxedAddress (W...) -> verify vault + u64 id      |
|  2. Policy Guard:    active == true, nonce == expected, amount <= per_tx,    |
|                      merchant in whitelist, spent_today + amount <= daily    |
|  3. CAP-87 Quantum:  env.crypto().ml_dsa_44_verify(&pk, &msg160, &sig, &ctx) |
|                      (Invalid / tampered 1-byte sig => host panic & revert)  |
|  4. SAC Settlement:  Native XLM SAC transfer(vault -> merchant, amount)      |
|                      + emit on-chain x402_pay receipt event                  |
+------------------------------------------------------------------------------+
```

</details>

---

## Stellar Protocol 30 ("Bell") Features Used

| Protocol 30 Primitive | Exact Implementation in BellGuard | Why It Matters |
|---|---|---|
| **CAP-87: Post-Quantum `ML-DSA-44` Verification** | `env.crypto().ml_dsa_44_verify(&pq_pubkey, &payload_160, &pq_signature, &context)` in `contracts/bellguard/src/lib.rs`, paired with `@noble/post-quantum@0.8.0` (`ml_dsa44`) in Node.js | Native NIST FIPS 204 post-quantum signature verification on-chain with `1,312B` public keys, `2,420B` signatures, and context string `"bellguard-p30-v1"`. Flipping a single bit in the signature triggers a host verification panic and rolls back the transaction. |
| **CAP-84: Muxed Contract Addresses (`W...`)** | `MuxedAddress` parameter on `pay_x402` and `deposit`; encoded via `@stellar/stellar-sdk@17.5.0` `encodeMuxedContractAddress(contractId, agentId)` / `StrKey.encodeMuxedContract` | Maps up to `2^64` isolated virtual AI sub-agents (e.g., `#101 Research Bot`, `#102 Data Fetcher`) onto a **single** Soroban vault contract without deploying per-agent wallets. |
| **160-Byte Domain-Separated Signing Payload** | Fixed 160-byte canonical message binding network identity, vault contract address (`ToXdr`), merchant address (`ToXdr`), `agent_id`, `amount`, `nonce`, and `SHA-256(resource_url)` | Prevents cross-network replay (Testnet vs Mainnet), cross-vault replay, merchant substitution by relayers, and duplicate payment replay. Cross-verified deterministically via `contracts/bellguard/test_vector.json`. |
| **Native XLM SAC Settlement** | `soroban_sdk::token::Client` transferring Testnet Native XLM SAC (`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`) directly from vault to whitelisted merchant | Real token movement on Stellar Testnet with immediate finality and auditable Stellar Expert transaction links. |

### Exact 160-Byte Domain-Separated Signing Payload

Both `contracts/bellguard/src/lib.rs` (Soroban Rust) and `src/sdk/bellguard.mjs` (Node.js) construct the identical 160-byte canonical message before invoking FIPS 204 `ML-DSA-44` with context `"bellguard-p30-v1"`:

| Byte Offset | Length | Field | On-Chain Derivation (`soroban-sdk v30`) | Security Guarantee |
|---|---:|---|---|---|
| `[0..32]` | 32 B | `network_id` | `env.ledger().network_id()` (`SHA-256(networkPassphrase)`) | Prevents cross-network replay (Testnet vs. Mainnet) |
| `[32..64]` | 32 B | `vault_hash` | `SHA-256(env.current_contract_address().to_xdr(&env))` | Prevents cross-vault contract replay |
| `[64..96]` | 32 B | `merchant_hash` | `SHA-256(merchant.to_xdr(&env))` | Prevents relayer recipient substitution |
| `[96..104]` | 8 B | `agent_id` | `agent_id.to_be_bytes()` (`u64` big-endian) | Binds signature to CAP-84 `W...` sub-agent ID |
| `[104..120]` | 16 B | `amount` | `amount.to_be_bytes()` (`i128` big-endian stroops) | Locks exact settlement amount |
| `[120..128]` | 8 B | `nonce` | `nonce.to_be_bytes()` (`u64` big-endian) | Strictly monotonic replay protection |
| `[128..160]` | 32 B | `resource_hash` | `SHA-256(resource_url)` (`BytesN<32>`) | Binds payment directly to the requested x402 API resource |

### Protocol 30 Benchmark: Ed25519 vs. NIST FIPS 204 ML-DSA-44 (`CAP-87`)

| Dimension | Classical Ed25519 (Baseline) | NIST FIPS 204 ML-DSA-44 (`CAP-87` · Protocol 30) | Delta / Protocol 30 Engineering Note |
|---|---|---|---|
| **Public Key Size** | `32 B` (`1.0x`) | `1,312 B` (`41.0x`) | Stored per CAP-84 `u64 agent_id` inside one shared vault |
| **Signature Size** | `64 B` (`1.0x`) | `2,420 B` (`37.8x`) | Passed per `pay_x402` call (`BytesN<2420>`) |
| **Signed Payload** | Variable / raw tx | `160 B` domain-separated payload (`context: "bellguard-p30-v1"`) | Canonical binding of network, vault, merchant, agent, amount, nonce & resource hash |
| **Quantum Security** | Classical 128-bit (**Shor-vulnerable**) | **NIST FIPS 204 Level 2** (Module-LWE / Module-SIS) | Quantum-resistant autonomous treasury authorization |
| **Soroban Execution** | Classical host `ed25519_verify` | Native host `env.crypto().ml_dsa_44_verify()` | Offloads lattice math out of WASM guest instruction budget |
| **Live Browser Telemetry** | Live `10x` Sign & Verify (`ms/op`) via `@stellar/stellar-sdk@17.5.0` | Live `10x` Keygen, Sign & Verify (`ms/op`, `verifies/s`) + 1-byte tamper reject via `@noble/post-quantum@0.8.0` | Measured client-side on the live playground over 10 distinct `160 B` payloads |

> **Live Browser Benchmark Telemetry:** Open the [BellGuard Live Playground](https://liaojunkainiuboyi.github.io/bellguard-stellar/) and click **CAP-87 Live Browser Benchmark (10x ML-DSA-44 Sign + Verify)** to measure live `ms/op` sign/verify latency and throughput directly on your machine using 100% locally vendored bundles (zero external CDN assets). Benchmark runs are logged to the Audit Receipt Stream stamped **`IN-BROWSER CAP-87 CRYPTO SIMULATION`** so they are never confused with broadcast **`ON-CHAIN VERIFIED STATE`** Testnet transactions.

---

## Live Stellar Testnet Deployment (Protocol 30)

> **Verified Live on Stellar Testnet Protocol 30 ("Bell")** — Compiled via [GitHub Actions Run #49232706534](https://github.com/liaojunkainiuboyi/bellguard-stellar/actions/runs/49232706534) (`10/10` Rust unit tests passing, `13,166 B` Protocol v30 WASM, SHA-256 `a6f4a48cb8c8d3e89f66c1db10e08f1bc8d29065491edff15d1c474be4159764`), deployed live to Testnet, and verified end-to-end (`6/6` live Testnet assertions passing via `npm run test:e2e`). Full public manifest in [`deployment.json`](./deployment.json).

| Artifact / Proof | Identifier / Hash | Stellar Expert Testnet Verification |
|---|---|---|
| **Network & Protocol** | Stellar Testnet (`Test SDF Network ; September 2015`) · Protocol `30` | [Soroban Testnet RPC](https://soroban-testnet.stellar.org) |
| **Native XLM SAC Asset** | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` | [View Asset Contract](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC) |
| **BellGuard Vault Contract (`C...`)** | `CD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AWFB` | [View Vault Contract](https://stellar.expert/explorer/testnet/contract/CD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AWFB) |
| **Agent #101 (`Research Bot`) CAP-84 (`W...`)** | `WD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AAAAAAAAAAAAMWWBC` | Derived from `CD2SN...AWFB` + `u64(101)` (2 XLM/tx, 10 XLM/day) |
| **Agent #102 (`Data Fetcher`) CAP-84 (`W...`)** | `WD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AAAAAAAAAAAAM3HSC` | Derived from `CD2SN...AWFB` + `u64(102)` (1 XLM/tx, 5 XLM/day) |
| **WASM Upload & Contract Deploy** | `c001b46d...ecec1b4` · `470ad828...07add00` (Ledgers `#6241759`–`#6241760`) | [Upload Tx](https://stellar.expert/explorer/testnet/tx/c001b46d8ef029b38b65357173bbae6bf8531f86d34d59d54d676a916ecec1b4) · [Deploy Tx](https://stellar.expert/explorer/testnet/tx/470ad828d45e270f6325281bda4030b6545a8837e720187bc9b81ea4107add00) |
| **Init & 200 XLM CAP-84 Deposit** | `e1af2f92...b2e0735` · `5d1f9e7c...a0dbd1c` (Ledgers `#6241761`–`#6241762`) | [Init Tx](https://stellar.expert/explorer/testnet/tx/e1af2f92c2d281ddc4f876c91edda859f3dbe2e293e0ca4263d667b9bd2e0735) · [Deposit 200 XLM Tx](https://stellar.expert/explorer/testnet/tx/5d1f9e7ca5f044c41fcd160b4991cc43576c61e59a2a6c4e0413e8582a0dbd1c) |
| **Agent Registrations (`#101`, `#102`)** | `872f1ee1...9c396f1` · `ceaffa30...83d14b5` (Ledgers `#6241763`–`#6241764`) | [Register #101 Tx](https://stellar.expert/explorer/testnet/tx/872f1ee1432caf9a1d1d85858d8f8c36672f6d76a7ec0158a7a931fe29c396f1) · [Register #102 Tx](https://stellar.expert/explorer/testnet/tx/ceaffa3014cfd7044c3134d4b11aac9f1958ecd296598f64b87fb7ed283d14b5) |
| **Live CAP-87 ML-DSA-44 `pay_x402` Settlement** | `8cf11aed05734bbe5e9f934f52bd90897ff3ac7ff82126f5d5815e33a14d15f7` (`0.5 XLM -> HTTP 200`) | [View Live ML-DSA-44 Settlement Tx](https://stellar.expert/explorer/testnet/tx/8cf11aed05734bbe5e9f934f52bd90897ff3ac7ff82126f5d5815e33a14d15f7) |
| **Live Circuit-Breaker Toggle (`set_agent_active`)** | `e17ec704bf9f1eff90a38bfdbaf9c3e73fcb74fb811ff12b9cbb24de8683f13f` (Agent `#102`) | [View Circuit-Breaker Tx](https://stellar.expert/explorer/testnet/tx/e17ec704bf9f1eff90a38bfdbaf9c3e73fcb74fb811ff12b9cbb24de8683f13f) |

---

## Quick Start (1-Command Local Run)

### Prerequisites
- **Node.js `>= 22.0.0`** (tested on `Node.js v24.21.0`) and `npm`
- **No local Rust toolchain required** to run the dashboard, cryptographic tests, or Testnet deployment (Rust WASM compilation & unit tests run via GitHub Actions in `.github/workflows/`).

### Run Immediately

```bash
git clone https://github.com/liaojunkainiuboyi/bellguard-stellar.git bellguard-stellar
cd bellguard-stellar
npm install && npm run demo
```

Then open **[http://localhost:3000](http://localhost:3000)** in your browser.

### What You Can Click & Verify in 60 Seconds

1. **Inspect Live Telemetry & CAP-84 Sub-Agents** (left panel):
   - Verify the mode badge (`TESTNET LIVE · Protocol 30` when configured with `.env`, or `LOCAL SIM` out of the box).
   - Inspect **Agent #101 (`Research Bot`)** and **Agent #102 (`Data Fetcher`)** — each displaying its distinct **CAP-84 `W...` Muxed Contract Address**, **ML-DSA-44 public key SHA-256 fingerprint**, per-tx limit, 24h spend progress bar, replay nonce, and live circuit-breaker switch.
2. **Run the 4 Interactive Live Scenarios** (right panel):
   - **Run Valid Post-Quantum x402 Payment (CAP-87 + CAP-84)**: Triggers an HTTP 402 payment challenge from `/api/x402/intel`, signs the 160-byte domain-separated payload with NIST FIPS 204 `ML-DSA-44` (`2,420B`), settles via `pay_x402`, increments nonce & daily spend, unlocks the paid intelligence payload, and emits a clickable Stellar Expert Testnet link (in Testnet Live mode).
   - **Test Policy Guard: Exceed Per-Tx Limit**: Attempts a payment exceeding `per_tx_limit` -> deterministically rejected (`ExceedsPerTxLimit`, error `#6`) with zero funds moved.
   - **Test Policy Guard: Unauthorized Merchant**: Attempts to pay a rogue non-whitelisted Stellar address -> deterministically rejected (`MerchantNotAllowed`, error `#5`).
   - **Test CAP-87 Quantum Guard: Tampered 1-Byte ML-DSA-44 Signature**: Flips 1 byte inside the 2,420-byte ML-DSA-44 signature -> rejected by `ml_dsa_44_verify` (Soroban host panic on Testnet / identical FIPS 204 verification failure in Local Sim).
3. **Test the Emergency Circuit Breaker**:
   - Click **Pause Circuit Breaker** on Agent #101, then re-run **Run Valid Post-Quantum x402 Payment** -> immediately blocked (`AgentPaused`, error `#4`) without moving vault funds. Click **Resume Agent** to restore spending.

---

## Honest Disclosure: Live Testnet Mode vs. Local Simulator Fallback

To ensure every judge can evaluate BellGuard **both** instantaneously with zero setup **and** against live Stellar Testnet Protocol 30:

| Capability | **TESTNET LIVE Mode** (`.env` configured) | **LOCAL SIM Fallback Mode** (Zero-config default) |
|---|---|---|
| **Mode Indicator in Dashboard** | Green pulsing badge: `TESTNET LIVE · Protocol 30` | Amber badge: `LOCAL SIM · Protocol 30` + explicit top notice banner |
| **ML-DSA-44 (FIPS 204) Keygen & Signing** | **Real** (`@noble/post-quantum@0.8.0`, 1312B PK / 2420B Sig / 160B payload) | **Real** (exact same `@noble/post-quantum@0.8.0` cryptography — NOT mocked) |
| **CAP-84 `W...` Address Encoding** | **Real** (`@stellar/stellar-sdk@17.5.0` SEP-23 muxed contract strkey) | **Real** (exact same `@stellar/stellar-sdk@17.5.0` encoding) |
| **HTTP 402 Challenge & Resource Unlock** | **Real** (`/api/x402/intel` HTTP 402 handshake + receipt verification) | **Real** (exact same `/api/x402/intel` handshake) |
| **Smart Contract Verification & Settlement** | **Live Soroban RPC** (`https://soroban-testnet.stellar.org`) executing deployed `bellguard.wasm` (`env.crypto().ml_dsa_44_verify` + Native XLM SAC transfer) | **In-process deterministic mirror** of `BellGuardVault` enforcing the exact same ML-DSA-44 verification (`ml_dsa44.verify`), nonce, whitelist, per-tx/daily limits, and circuit breaker without broadcasting to Testnet |
| **Explorer Links** | Real clickable **Stellar Expert Testnet** contract & transaction links | Clearly labeled `LOCAL SIM RECEIPT HASH` (never fakes Stellar Expert links) |

> **Zero Hidden Mocks**: When running without `.env`, the UI explicitly labels itself `LOCAL SIM` and never fabricates Testnet hashes. Supplying a deployed `BELLGUARD_CONTRACT_ID` and Testnet keys in `.env` switches automatically to `TESTNET LIVE · Protocol 30`.

---

## Deploying to Live Stellar Testnet

1. Copy the environment template (never commit `.env`):
   ```bash
   cp .env.example .env
   ```
2. Run the automated Testnet deployment & funding script (uses Friendbot for Testnet XLM, deploys compiled `bellguard.wasm`, initializes with Native XLM SAC, deposits vault liquidity, and registers Agent #101 & Agent #102):
   ```bash
   npm run deploy:testnet
   ```
3. Start the dashboard in **TESTNET LIVE** mode:
   ```bash
   npm run demo
   ```
4. Run the automated verification suites:
   ```bash
   npm run test:crypto   # Cross-checks 160B payload, CAP-84 W... encoding & ML-DSA-44 test vector
   npm run test:e2e      # Runs all 4 scenarios end-to-end against the active backend
   ```

---

## Smart Contract Interface & Error Codes (`contracts/bellguard/src/lib.rs`)

### Entrypoints
- `init(admin: Address, payment_token: Address)` — Binds vault administrator and settlement SAC token (Testnet Native XLM SAC).
- `register_agent(agent_id: u64, pq_pubkey: BytesN<1312>, per_tx_limit: i128, daily_limit: i128, allowed_merchants: Vec<Address>)` — Registers an AI sub-agent's ML-DSA-44 public key and spend guardrails under its CAP-84 `agent_id`.
- `set_agent_active(agent_id: u64, active: bool)` — Instant emergency circuit breaker to pause or resume an individual sub-agent.
- `deposit(from: Address, vault_muxed: MuxedAddress, amount: i128)` — Funds the shared vault while tagging deposits via CAP-84 `MuxedAddress`.
- `pay_x402(agent_muxed: MuxedAddress, merchant: Address, amount: i128, nonce: u64, resource_hash: BytesN<32>, pq_signature: BytesN<2420>) -> u64` — Validates CAP-84 routing, policy limits, merchant whitelist, monotonic nonce, and CAP-87 `ml_dsa_44_verify`, then settles SAC XLM to `merchant` and emits an `x402_pay` event.
- `get_agent(agent_id: u64)` & `get_stats()` — Read-only telemetry queries.

### Deterministic Guard Error Codes
| Code | Error Variant | Trigger Condition |
|---:|---|---|
| `1` | `AlreadyInitialized` | `init` called more than once |
| `2` | `NotInitialized` | Vault accessed before `init` |
| `3` | `AgentNotFound` | Unknown CAP-84 `agent_id` |
| `4` | `AgentPaused` | Sub-agent circuit breaker engaged (`active == false`) |
| `5` | `MerchantNotAllowed` | Recipient not in agent's whitelisted merchants |
| `6` | `ExceedsPerTxLimit` | Payment amount exceeds `per_tx_limit` |
| `7` | `ExceedsDailyLimit` | Rolling 24h spend (`spent_today + amount`) exceeds `daily_limit` |
| `8` | `InvalidAmount` | Non-positive amount or invalid limit configuration |
| `9` | `InvalidNonce` | Replay attempt or out-of-order monotonic nonce |
| `10` | `MissingMuxedAgentId` | Non-muxed address supplied where CAP-84 `W...` is required |
| `11` | `WrongVaultTarget` | `W...` base contract address does not match this vault |
| `Host Panic` | `ml_dsa_44_verify` failure | Invalid or 1-byte tampered NIST FIPS 204 ML-DSA-44 signature |

---

## HTTP API Reference (`scripts/server.mjs`)

| Method & Route | Request Body | Description |
|---|---|---|
| `GET /api/status` | — | Returns execution mode (`TESTNET LIVE` / `LOCAL SIM`), Contract ID, Explorer URL, Vault XLM balance, total settled, tx count, and Agent #101 / #102 policies. |
| `POST /api/agent/toggle` | `{ "agentId": 101, "active": false }` | Toggles an agent's circuit breaker (`set_agent_active`) on-chain or in local sim. |
| `POST /api/demo/scenario` | `{ "scenario": "authorized_x402" \| "over_per_tx_limit" \| "rogue_merchant" \| "tampered_mldsa_sig", "agentId": 101 }` | Executes the complete HTTP 402 -> ML-DSA-44 sign -> Soroban `pay_x402` -> x402 response flow and returns a full cryptographic audit receipt. |
| `GET /api/x402/intel` | Optional payment proof header | Protected paid tool endpoint returning `HTTP 402 Payment Required` with Stellar payment challenge until valid settlement proof is supplied. |

---

## Repository Layout

```text
bellguard-stellar/
├── apps/
│   └── web/
│       ├── index.html             # Zero-build-step dark fintech dashboard markup
│       ├── styles.css             # Responsive dark fintech design system
│       └── app.js                 # Live telemetry, circuit breakers, scenario runner & audit stream
├── contracts/
│   └── bellguard/
│       ├── Cargo.toml             # soroban-sdk = "30.0.0"
│       ├── src/lib.rs             # BellGuardVault (CAP-87 ml_dsa_44_verify + CAP-84 MuxedAddress)
│       └── test_vector.json       # Deterministic NIST FIPS 204 ML-DSA-44 cross-language test vector
├── src/
│   └── sdk/
│       └── bellguard.mjs          # Core ML-DSA-44, CAP-84 W..., 160B payload, Soroban RPC & Local Sim SDK
├── scripts/
│   ├── server.mjs                 # Dashboard static host, x402 API, Testnet/Local-Sim orchestrator
│   ├── deploy-testnet.mjs         # Automated Stellar Testnet Protocol 30 deployment & setup
│   ├── demo-e2e.mjs               # End-to-end verification across all 4 security scenarios
│   └── test-crypto.mjs            # Cryptographic parity check (ML-DSA-44 + CAP-84 + 160B payload)
├── .github/workflows/             # Rust cargo test + Protocol 30 wasm32v1-none CI build
├── .env.example                   # Clean secret-free environment template (precedence: env > .env.local > .env)
├── .gitignore                     # Strictly excludes .env, .env.local, bin/, node_modules/, keys, target/
├── package.json                   # Pinned @stellar/stellar-sdk@17.5.0 & @noble/post-quantum@0.8.0
└── LICENSE                        # MIT License
```

---

## Security & Secret Hygiene

- No private keys (`S...`), ML-DSA secret keys, or `.env` files are committed to this repository.
- `.gitignore` explicitly excludes `.env`, `.env.local`, `bin/`, `node_modules/`, `artifacts/`, `contracts/**/target/`, and local key files.
- All Testnet funding uses Stellar's official Testnet Friendbot and test-only XLM.

---

## License

Released under the [MIT License](./LICENSE).
