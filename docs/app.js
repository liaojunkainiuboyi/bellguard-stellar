// BellGuard — Zero-Backend Static GitHub Pages Interactive Playground
// - LIVE ON-CHAIN TESTNET TELEMETRY: Direct browser JSON-RPC against https://soroban-testnet.stellar.org
// - REAL IN-BROWSER NIST FIPS 204 ML-DSA-44 SANDBOX: @noble/post-quantum@0.8.0 + WebCrypto SHA-256
// - INTERACTIVE CAP-84 W... MUXED ADDRESS EXPLORER: @stellar/stellar-sdk@17.5.0 StrKey codec

const DEFAULT_RPC_URL = 'https://soroban-testnet.stellar.org';
const DEFAULT_HORIZON_URL = 'https://horizon-testnet.stellar.org';
const STELLAR_EXPERT_BASE = 'https://stellar.expert/explorer/testnet';
const DEFAULT_CONTRACT_ID = 'CD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AWFB';
const DEFAULT_PAYMENT_TOKEN = 'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC';
const DEFAULT_MERCHANT = 'GCADJQXGFEEA5ATLCCQUQ53GWWHSQR7UQAX557EOJOV62LVS7UC3C4SY';
const DEFAULT_ROGUE_MERCHANT = 'GBJ57QARJCH2IMEOA5EABJQIWWTQENXUHOJTIWYZO7X4MMVDOTRSKLKJ';
const NETWORK_PASSPHRASE = 'Test SDF Network ; September 2015';

const MLDSA_CONTEXT_STRING = 'bellguard-p30-v1';
const MLDSA_CONTEXT = new TextEncoder().encode(MLDSA_CONTEXT_STRING);
const MLDSA44_PUBLIC_KEY_BYTES = 1312;
const MLDSA44_SK_BYTES = 2560;
const MLDSA44_SIGNATURE_BYTES = 2420;
const ED25519_PUBLIC_KEY_BYTES = 32;
const ED25519_SIGNATURE_BYTES = 64;
const BENCHMARK_ITERATIONS = 10;
const X402_PAYLOAD_BYTES = 160;
const STROOPS_PER_XLM = 10_000_000n;
const SECONDS_PER_DAY = 86_400n;
const X402_INTEL_PRICE_STROOPS = 5_000_000n; // 0.5 XLM
const PROVENANCE_ONCHAIN_LABEL = 'ON-CHAIN VERIFIED STATE';
const PROVENANCE_SIMULATION_LABEL = 'IN-BROWSER CAP-87 CRYPTO SIMULATION';

const BELLGUARD_ERRORS = Object.freeze({
  1: { code: 1, name: 'AlreadyInitialized', message: 'Vault contract is already initialized' },
  2: { code: 2, name: 'NotInitialized', message: 'Vault contract is not initialized' },
  3: { code: 3, name: 'AgentNotFound', message: 'Agent policy not found for CAP-84 agent_id' },
  4: { code: 4, name: 'AgentPaused', message: 'Agent is paused by emergency circuit breaker' },
  5: { code: 5, name: 'MerchantNotAllowed', message: 'Merchant address is not in agent whitelist' },
  6: { code: 6, name: 'ExceedsPerTxLimit', message: 'Payment amount exceeds agent per-transaction limit' },
  7: { code: 7, name: 'ExceedsDailyLimit', message: 'Payment amount exceeds agent 24h rolling daily limit' },
  8: { code: 8, name: 'InvalidAmount', message: 'Amount or limit must be strictly positive' },
  9: { code: 9, name: 'InvalidNonce', message: 'Nonce mismatch (replay protection triggered)' },
  10: { code: 10, name: 'MissingMuxedAgentId', message: 'CAP-84 MuxedAddress missing u64 agent_id' },
  11: { code: 11, name: 'WrongVaultTarget', message: 'CAP-84 MuxedAddress targets a different contract' },
  12: { code: 12, name: 'AgentAlreadyExists', message: 'Agent ID is already registered in vault' },
  13: { code: 13, name: 'InsufficientVaultBalance', message: 'Vault token balance is lower than requested transfer amount' },
  14: { code: 14, name: 'Overflow', message: 'Arithmetic overflow while updating vault accounting' },
});

const SCENARIO_META = Object.freeze({
  authorized_x402: {
    label: 'Valid Post-Quantum x402 Payment (CAP-87 + CAP-84)',
    guardType: 'valid',
  },
  over_per_tx_limit: {
    label: 'Policy Guard: Exceed Per-Tx Limit (ExceedsPerTxLimit #6)',
    guardType: 'policy',
  },
  rogue_merchant: {
    label: 'Policy Guard: Rogue Merchant (MerchantNotAllowed #5)',
    guardType: 'policy',
  },
  tampered_mldsa_sig: {
    label: 'CAP-87 Quantum Guard: Tampered 1-Byte ML-DSA-44 Signature',
    guardType: 'quantum',
  },
  replay_nonce: {
    label: 'Replay Guard: Reused / Stale Nonce Attack (InvalidNonce #9)',
    guardType: 'policy',
  },
});

const state = {
  sdk: null,
  mlDsa44: null,
  deployment: null,
  live: null,
  sandbox: null,
  sandboxKeys: new Map(), // agentId -> { publicKey, secretKey, fingerprint, keygenMs }
  selectedAgentId: 101,
  receipts: [],
  busyScenario: null,
  busyBenchmark: false,
  pipelineTimer: null,
};

const dom = {
  rpcBadge: document.getElementById('rpcBadge'),
  rpcBadgeText: document.getElementById('rpcBadgeText'),
  contractIdDisplay: document.getElementById('contractIdDisplay'),
  copyContractBtn: document.getElementById('copyContractBtn'),
  contractExplorerLink: document.getElementById('contractExplorerLink'),
  syncLiveBtn: document.getElementById('syncLiveBtn'),
  syncIcon: document.getElementById('syncIcon'),
  rpcTelemetryMeta: document.getElementById('rpcTelemetryMeta'),

  vaultBalanceValue: document.getElementById('vaultBalanceValue'),
  vaultBalanceSub: document.getElementById('vaultBalanceSub'),
  totalSettledValue: document.getElementById('totalSettledValue'),
  totalSettledSub: document.getElementById('totalSettledSub'),
  txCountValue: document.getElementById('txCountValue'),
  txCountSub: document.getElementById('txCountSub'),

  agentCountPill: document.getElementById('agentCountPill'),
  agentsContainer: document.getElementById('agentsContainer'),

  muxedContractInput: document.getElementById('muxedContractInput'),
  muxedAgentIdInput: document.getElementById('muxedAgentIdInput'),
  muxedEncodeOutput: document.getElementById('muxedEncodeOutput'),
  muxedEncodedValue: document.getElementById('muxedEncodedValue'),
  muxedRawHex: document.getElementById('muxedRawHex'),
  copyMuxedBtn: document.getElementById('copyMuxedBtn'),
  sendToDecoderBtn: document.getElementById('sendToDecoderBtn'),
  presetChips: Array.from(document.querySelectorAll('[data-muxed-preset]')),

  muxedDecodeInput: document.getElementById('muxedDecodeInput'),
  muxedDecodeOutput: document.getElementById('muxedDecodeOutput'),
  decodeMatchPill: document.getElementById('decodeMatchPill'),
  decodedContractId: document.getElementById('decodedContractId'),
  decodedAgentId: document.getElementById('decodedAgentId'),
  decodedTargetCheck: document.getElementById('decodedTargetCheck'),

  targetAgentSelect: document.getElementById('targetAgentSelect'),
  cryptoEngineBadge: document.getElementById('cryptoEngineBadge'),
  rotateKeysBtn: document.getElementById('rotateKeysBtn'),
  resetSandboxBtn: document.getElementById('resetSandboxBtn'),
  runBenchmarkBtn: document.getElementById('runBenchmarkBtn'),
  runBenchmarkBtnText: document.getElementById('runBenchmarkBtnText'),
  benchStatusPill: document.getElementById('benchStatusPill'),
  benchEdSign: document.getElementById('benchEdSign'),
  benchEdVerify: document.getElementById('benchEdVerify'),
  benchPqSign: document.getElementById('benchPqSign'),
  benchPqVerify: document.getElementById('benchPqVerify'),
  benchSummaryBar: document.getElementById('benchSummaryBar'),
  scenarioButtons: Array.from(document.querySelectorAll('.scenario-btn')),
  pipeSteps: Array.from(document.querySelectorAll('.pipe-step')),

  receiptCountPill: document.getElementById('receiptCountPill'),
  clearStreamBtn: document.getElementById('clearStreamBtn'),
  receiptStream: document.getElementById('receiptStream'),

  ciRunLink: document.getElementById('ciRunLink'),
  proofContractId: document.getElementById('proofContractId'),
  proofWasmHash: document.getElementById('proofWasmHash'),
  proofRustTests: document.getElementById('proofRustTests'),
  proofE2eSummary: document.getElementById('proofE2eSummary'),
  proofTxTableBody: document.getElementById('proofTxTableBody'),

  txVerifier: document.getElementById('txVerifier'),
  txVerifyForm: document.getElementById('txVerifyForm'),
  txHashInput: document.getElementById('txHashInput'),
  verifyTxBtn: document.getElementById('verifyTxBtn'),
  txVerifyResult: document.getElementById('txVerifyResult'),

  toastContainer: document.getElementById('toastContainer'),
};

// ---------------------------------------------------------------------------
// Byte, Crypto & Formatting Utilities (100% Browser-Native, Zero Node Buffer)
// ---------------------------------------------------------------------------

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function truncateMiddle(str, start = 8, end = 6) {
  if (!str || typeof str !== 'string') return '--';
  if (str.length <= start + end + 3) return str;
  return `${str.slice(0, start)}...${str.slice(-end)}`;
}

function toUint8Array(input) {
  if (input instanceof Uint8Array) return input;
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (Array.isArray(input)) return Uint8Array.from(input);
  if (typeof input === 'string') {
    const clean = input.startsWith('0x') ? input.slice(2) : input;
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i += 1) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }
  throw new TypeError('Unsupported binary input');
}

function bytesToHex(bytes) {
  const arr = toUint8Array(bytes);
  let hex = '';
  for (let i = 0; i < arr.length; i += 1) {
    hex += arr[i].toString(16).padStart(2, '0');
  }
  return hex;
}

async function sha256Bytes(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : toUint8Array(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(digest);
}

async function sha256Hex(input) {
  return bytesToHex(await sha256Bytes(input));
}

function formatXlmFromStroops(stroops) {
  const value = BigInt(stroops ?? 0n);
  const negative = value < 0n;
  const abs = negative ? -value : value;
  const whole = abs / STROOPS_PER_XLM;
  const frac = (abs % STROOPS_PER_XLM).toString().padStart(7, '0').replace(/0+$/, '');
  const wholeFormatted = Number(whole).toLocaleString('en-US');
  if (!frac) return `${negative ? '-' : ''}${wholeFormatted}.00`;
  const padded = frac.length < 2 ? frac.padEnd(2, '0') : frac;
  return `${negative ? '-' : ''}${wholeFormatted}.${padded}`;
}

function formatTime(isoOrDate) {
  const d = isoOrDate ? new Date(isoOrDate) : new Date();
  if (Number.isNaN(d.getTime())) return new Date().toLocaleTimeString();
  return d.toLocaleTimeString('en-US', { hour12: false });
}

function showToast(message, variant = 'ok') {
  const el = document.createElement('div');
  el.className = `toast toast-${variant}`;
  el.textContent = message;
  dom.toastContainer.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 0.25s ease';
    setTimeout(() => el.remove(), 260);
  }, 3200);
}

async function copyText(text, label = 'Value') {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    showToast(`${label} copied to clipboard`, 'ok');
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    showToast(`${label} copied to clipboard`, 'ok');
  }
}

function getActiveContractId() {
  return state.deployment?.contractId || DEFAULT_CONTRACT_ID;
}

function getActivePaymentToken() {
  return state.deployment?.paymentToken || DEFAULT_PAYMENT_TOKEN;
}

function getActiveRpcUrl() {
  return state.deployment?.rpcUrl || DEFAULT_RPC_URL;
}

function getActiveMerchant() {
  return state.deployment?.merchantAddress || DEFAULT_MERCHANT;
}

function getActiveRogueMerchant() {
  return state.deployment?.rogueMerchantAddress || DEFAULT_ROGUE_MERCHANT;
}

// ---------------------------------------------------------------------------
// Dependency Bootstrap (100% Local Vendored Bundles — Zero External CDN Fetches)
// ---------------------------------------------------------------------------

async function loadDependencies() {
  const sdk = window.StellarSdk || null;
  if (!sdk) {
    throw new Error('Vendored @stellar/stellar-sdk@17.5.0 (./vendor/stellar-sdk.min.js) failed to load');
  }

  const mlDsaMod = await import('./vendor/noble/ml-dsa.js');
  if (!mlDsaMod?.ml_dsa44) {
    throw new Error('Vendored @noble/post-quantum@0.8.0 (./vendor/noble/ml-dsa.js) failed to load');
  }

  state.sdk = sdk;
  state.mlDsa44 = mlDsaMod.ml_dsa44;
}

// ---------------------------------------------------------------------------
// CAP-84 W... Muxed Contract Codec (Exact Parity with src/sdk/bellguard.mjs)
// ---------------------------------------------------------------------------

function encodeAgentMuxedContract(contractId, agentId) {
  const { StrKey } = state.sdk;
  if (!StrKey.isValidContract(contractId)) {
    throw new TypeError(`Invalid Stellar Contract ID (expected C...): ${contractId}`);
  }
  const idBig = BigInt(agentId);
  if (idBig < 0n || idBig > 0xffffffffffffffffn) {
    throw new RangeError(`agent_id must be a valid u64 (0 .. 18446744073709551615)`);
  }
  const rawContract = toUint8Array(StrKey.decodeContract(contractId));
  const combined = new Uint8Array(40);
  combined.set(rawContract, 0);
  const view = new DataView(combined.buffer);
  view.setBigUint64(32, idBig, false);
  const muxedAddress = StrKey.encodeMuxedContract(combined);
  return {
    muxedAddress,
    contractId,
    agentId: idBig,
    rawContractHex: bytesToHex(rawContract),
    agentIdHex: bytesToHex(combined.subarray(32, 40)),
  };
}

function decodeAgentMuxedContract(muxedAddress) {
  const { StrKey } = state.sdk;
  if (!StrKey.isValidMuxedContract(muxedAddress)) {
    throw new TypeError('Invalid CAP-84 W... muxed contract StrKey (failed version or CRC16 checksum)');
  }
  const raw = toUint8Array(StrKey.decodeMuxedContract(muxedAddress));
  if (raw.length !== 40) {
    throw new RangeError(`Expected 40 decoded bytes, got ${raw.length}`);
  }
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  return {
    muxedAddress,
    contractId: StrKey.encodeContract(raw.slice(0, 32)),
    agentId: view.getBigUint64(32, false),
  };
}

// ---------------------------------------------------------------------------
// Exact 160-Byte Domain-Separated Payload Builder (contracts/bellguard/src/lib.rs)
// ---------------------------------------------------------------------------

function writeInt128BE(view, value, offset) {
  const big = BigInt(value);
  const MIN_I128 = -(1n << 127n);
  const MAX_I128 = (1n << 127n) - 1n;
  if (big < MIN_I128 || big > MAX_I128) {
    throw new RangeError(`i128 value out of range: ${value}`);
  }
  const unsigned = big < 0n ? (1n << 128n) + big : big;
  const hi = unsigned >> 64n;
  const lo = unsigned & 0xffffffffffffffffn;
  view.setBigUint64(offset, hi, false);
  view.setBigUint64(offset + 8, lo, false);
}

async function buildX402SigningPayload({
  networkPassphrase = NETWORK_PASSPHRASE,
  contractId,
  merchantAddress,
  agentId,
  amountStroops,
  nonce,
  resourceHash,
}) {
  const { Address } = state.sdk;
  const networkId = await sha256Bytes(networkPassphrase);
  const contractXdr = toUint8Array(new Address(contractId).toScVal().toXDR());
  const merchantXdr = toUint8Array(new Address(merchantAddress).toScVal().toXDR());
  const contractXdrHash = await sha256Bytes(contractXdr);
  const merchantXdrHash = await sha256Bytes(merchantXdr);
  const resHashBytes = toUint8Array(resourceHash);
  if (resHashBytes.length !== 32) {
    throw new RangeError(`resourceHash must be 32 bytes, got ${resHashBytes.length}`);
  }

  const payload = new Uint8Array(X402_PAYLOAD_BYTES);
  payload.set(networkId, 0);
  payload.set(contractXdrHash, 32);
  payload.set(merchantXdrHash, 64);

  const view = new DataView(payload.buffer);
  view.setBigUint64(96, BigInt(agentId), false);
  writeInt128BE(view, BigInt(amountStroops), 104);
  view.setBigUint64(120, BigInt(nonce), false);
  payload.set(resHashBytes, 128);

  return {
    payload,
    payloadHex: bytesToHex(payload),
    parts: {
      networkIdHex: bytesToHex(networkId),
      contractXdrHashHex: bytesToHex(contractXdrHash),
      merchantXdrHashHex: bytesToHex(merchantXdrHash),
      resourceHashHex: bytesToHex(resHashBytes),
    },
  };
}

// ---------------------------------------------------------------------------
// Live Stellar Protocol 30 Soroban Testnet JSON-RPC Telemetry
// ---------------------------------------------------------------------------

async function simulateReadOnlyContractCall({ server, contractId, method, args = [] }) {
  const { Account, Contract, Keypair, TransactionBuilder, rpc, scValToNative } = state.sdk;
  const dummyAccount = new Account(Keypair.random().publicKey(), '0');
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(dummyAccount, {
    fee: '100',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(sim.error || `Simulation error in ${method}`);
  }
  if (!sim.result?.retval) return null;
  return scValToNative(sim.result.retval);
}

async function fetchLiveTestnetState() {
  const { Address, nativeToScVal, rpc } = state.sdk;
  const rpcUrl = getActiveRpcUrl();
  const contractId = getActiveContractId();
  const paymentToken = getActivePaymentToken();
  const server = new rpc.Server(rpcUrl);

  const startedAt = performance.now();

  const [health, latestLedgerRes, versionInfo, statsRaw, sacBalRaw, agent101Raw, agent102Raw] =
    await Promise.all([
      server.getHealth(),
      server.getLatestLedger(),
      server.getVersionInfo().catch(() => null),
      simulateReadOnlyContractCall({ server, contractId, method: 'get_stats', args: [] }),
      simulateReadOnlyContractCall({
        server,
        contractId: paymentToken,
        method: 'balance',
        args: [new Address(contractId).toScVal()],
      }).catch(async () =>
        simulateReadOnlyContractCall({ server, contractId, method: 'get_vault_balance', args: [] }),
      ),
      simulateReadOnlyContractCall({
        server,
        contractId,
        method: 'get_agent',
        args: [nativeToScVal(101n, { type: 'u64' })],
      }),
      simulateReadOnlyContractCall({
        server,
        contractId,
        method: 'get_agent',
        args: [nativeToScVal(102n, { type: 'u64' })],
      }),
    ]);

  const latencyMs = Math.round(performance.now() - startedAt);
  const totalSettledStroops = Array.isArray(statsRaw) ? BigInt(statsRaw[0] ?? 0n) : 0n;
  const txCount = Array.isArray(statsRaw) ? Number(statsRaw[1] ?? 0n) : 0;
  const vaultBalanceStroops = BigInt(sacBalRaw ?? 0n);

  const agentMetaById = new Map(
    (state.deployment?.agents || []).map((a) => [Number(a.agentId), a]),
  );

  const rawAgents = [
    { id: 101, raw: agent101Raw, defaultName: 'Research Bot', role: 'Autonomous Market Intel' },
    { id: 102, raw: agent102Raw, defaultName: 'Data Fetcher', role: 'High-Freq Telemetry' },
  ];

  const agents = [];
  for (const item of rawAgents) {
    if (!item.raw) continue;
    const p = item.raw;
    const pkBytes = p.pq_pubkey ? toUint8Array(p.pq_pubkey) : new Uint8Array(0);
    const pqPubkeySha256 = pkBytes.length ? await sha256Hex(pkBytes) : '';
    const depMeta = agentMetaById.get(item.id);
    const muxed = encodeAgentMuxedContract(contractId, BigInt(item.id));
    const allowedMerchants = Array.isArray(p.allowed_merchants)
      ? p.allowed_merchants.map((m) => String(m))
      : [];

    agents.push({
      agentId: Number(p.agent_id ?? item.id),
      name: depMeta?.name || item.defaultName,
      role: item.role,
      muxedAddress: muxed.muxedAddress,
      pqPubkeyLength: pkBytes.length,
      pqPubkeySha256,
      pqPubkeyMatchesDeployment: depMeta?.pqPubkeySha256
        ? depMeta.pqPubkeySha256.toLowerCase() === pqPubkeySha256.toLowerCase()
        : null,
      perTxLimitStroops: BigInt(p.per_tx_limit ?? 0n),
      dailyLimitStroops: BigInt(p.daily_limit ?? 0n),
      spentTodayStroops: BigInt(p.spent_today ?? 0n),
      dayBucket: BigInt(p.day_bucket ?? 0n),
      nonce: BigInt(p.nonce ?? 0n),
      active: Boolean(p.active),
      allowedMerchants,
    });
  }

  return {
    rpcUrl,
    latencyMs,
    syncedAt: new Date().toISOString(),
    healthStatus: health?.status || 'healthy',
    latestLedger: latestLedgerRes?.sequence ?? health?.latestLedger ?? null,
    oldestLedger: health?.oldestLedger ?? null,
    ledgerRetentionWindow: health?.ledgerRetentionWindow ?? null,
    protocolVersion: latestLedgerRes?.protocolVersion ?? versionInfo?.protocolVersion ?? 30,
    rpcVersion: versionInfo?.version || null,
    contractId,
    paymentToken,
    vaultBalanceStroops,
    totalSettledStroops,
    txCount,
    agents,
  };
}

// ---------------------------------------------------------------------------
// In-Browser NIST FIPS 204 ML-DSA-44 Sandbox Engine (Zero Secrets Leaked)
// ---------------------------------------------------------------------------

async function generateEphemeralSandboxKeys() {
  const agentIds = [101, 102];
  let totalKeygenMs = 0;

  for (const id of agentIds) {
    const seed = crypto.getRandomValues(new Uint8Array(32));
    const t0 = performance.now();
    const { publicKey, secretKey } = state.mlDsa44.keygen(seed);
    const elapsed = performance.now() - t0;
    totalKeygenMs += elapsed;

    if (
      publicKey.length !== MLDSA44_PUBLIC_KEY_BYTES ||
      secretKey.length !== MLDSA44_SK_BYTES
    ) {
      throw new Error(`Unexpected ML-DSA-44 key sizes: ${publicKey.length}/${secretKey.length}`);
    }

    const fingerprint = await sha256Hex(publicKey);
    state.sandboxKeys.set(id, {
      publicKey,
      secretKey,
      fingerprint,
      keygenMs: Math.round(elapsed * 10) / 10,
    });
  }

  dom.cryptoEngineBadge.textContent = `ML-DSA-44 Ready · keygen ${Math.round(totalKeygenMs)}ms`;
  return totalKeygenMs;
}

function seedSandboxFromLive(live) {
  const sourceAgents = live?.agents?.length
    ? live.agents
    : (state.deployment?.agents || []).map((a) => ({
        agentId: Number(a.agentId),
        name: a.name,
        role: a.agentId === 101 ? 'Autonomous Market Intel' : 'High-Freq Telemetry',
        muxedAddress: a.muxedAddress,
        pqPubkeyLength: 1312,
        pqPubkeySha256: a.pqPubkeySha256,
        pqPubkeyMatchesDeployment: true,
        perTxLimitStroops: BigInt(a.perTxLimitStroops),
        dailyLimitStroops: BigInt(a.dailyLimitStroops),
        spentTodayStroops: a.agentId === 101 ? 5_000_000n : 0n,
        dayBucket: BigInt(Math.floor(Date.now() / 1000)) / SECONDS_PER_DAY,
        nonce: a.agentId === 101 ? 1n : 0n,
        active: true,
        allowedMerchants: [...(a.allowedMerchants || [getActiveMerchant()])],
      }));

  state.sandbox = {
    vaultBalanceStroops: live?.vaultBalanceStroops ?? 1_995_000_000n,
    totalSettledStroops: live?.totalSettledStroops ?? 5_000_000n,
    txCount: live?.txCount ?? 1,
    sandboxSettledCount: 0,
    agents: new Map(
      sourceAgents.map((a) => [
        a.agentId,
        {
          ...a,
          allowedMerchants: [...a.allowedMerchants],
        },
      ]),
    ),
  };
}

async function evaluateSandboxPayX402({
  agentMuxed,
  merchantAddress,
  amountStroops,
  nonce,
  resourceHash,
  pqSignature,
}) {
  const contractId = getActiveContractId();
  const amount = BigInt(amountStroops);
  const nonceBig = BigInt(nonce);
  const resHash = toUint8Array(resourceHash);
  const sigBytes = toUint8Array(pqSignature);

  const reject = (code, extra = {}) => {
    const info = BELLGUARD_ERRORS[code];
    return {
      ok: false,
      category: 'contract-policy',
      errorCode: `${info.name} (#${info.code})`,
      errorName: info.name,
      errorDetail: info.message,
      verifyMs: null,
      ...extra,
    };
  };

  if (amount <= 0n) return reject(8);

  let decoded;
  try {
    decoded = decodeAgentMuxedContract(agentMuxed);
  } catch {
    return reject(10);
  }
  if (decoded.contractId !== contractId) return reject(11);

  const agentId = Number(decoded.agentId);
  const policy = state.sandbox.agents.get(agentId);
  if (!policy) return reject(3);
  if (!policy.active) return reject(4);
  if (nonceBig !== policy.nonce) {
    return reject(9, {
      errorDetail: `Nonce mismatch: submitted #${nonceBig.toString()}, vault expects #${policy.nonce.toString()} (replay protection triggered)`,
    });
  }
  if (amount > policy.perTxLimitStroops) {
    return reject(6, {
      errorDetail: `Requested ${formatXlmFromStroops(amount)} XLM exceeds per-tx limit of ${formatXlmFromStroops(policy.perTxLimitStroops)} XLM`,
    });
  }
  if (!policy.allowedMerchants.includes(merchantAddress)) {
    return reject(5, {
      errorDetail: `Merchant ${truncateMiddle(merchantAddress, 8, 6)} is not in Agent #${agentId} whitelist`,
    });
  }

  const currentDay = BigInt(Math.floor(Date.now() / 1000)) / SECONDS_PER_DAY;
  if (currentDay > policy.dayBucket) {
    policy.dayBucket = currentDay;
    policy.spentTodayStroops = 0n;
  }
  const newSpent = policy.spentTodayStroops + amount;
  if (newSpent > policy.dailyLimitStroops) return reject(7);

  // Build exact 160-byte domain-separated payload (identical to contracts/bellguard/src/lib.rs)
  const { payload, payloadHex, parts } = await buildX402SigningPayload({
    networkPassphrase: NETWORK_PASSPHRASE,
    contractId,
    merchantAddress,
    agentId,
    amountStroops: amount,
    nonce: nonceBig,
    resourceHash: resHash,
  });

  // REAL NIST FIPS 204 ML-DSA-44 verification right inside the browser!
  const keyPair = state.sandboxKeys.get(agentId);
  const tVerify0 = performance.now();
  let sigValid = false;
  try {
    sigValid = Boolean(
      state.mlDsa44.verify(sigBytes, payload, keyPair.publicKey, { context: MLDSA_CONTEXT }),
    );
  } catch {
    sigValid = false;
  }
  const verifyMs = Math.round((performance.now() - tVerify0) * 10) / 10;

  if (!sigValid) {
    return {
      ok: false,
      category: 'cap87-crypto',
      errorCode: 'MlDsa44VerificationFailed (CAP87_ML_DSA_VERIFY_PANIC)',
      errorName: 'MlDsa44VerificationFailed',
      errorDetail:
        'Real FIPS 204 ml_dsa44.verify() returned false — mirrors CAP-87 native host ml_dsa_44_verify() panic on invalid signature',
      verifyMs,
      payloadHex,
      payloadParts: parts,
    };
  }

  if (state.sandbox.vaultBalanceStroops < amount) return reject(13);

  // Commit sandbox state transition
  policy.spentTodayStroops = newSpent;
  policy.nonce = nonceBig + 1n;
  state.sandbox.vaultBalanceStroops -= amount;
  state.sandbox.totalSettledStroops += amount;
  state.sandbox.txCount += 1;
  state.sandbox.sandboxSettledCount += 1;

  // Compute deterministic local sandbox digest (honestly labeled as sandbox-only!)
  const digestInput = new Uint8Array(payload.length + 64);
  digestInput.set(payload, 0);
  digestInput.set(sigBytes.subarray(0, 64), payload.length);
  const sandboxReceiptDigest = await sha256Hex(digestInput);

  return {
    ok: true,
    verifyMs,
    payloadHex,
    payloadParts: parts,
    sandboxReceiptDigest,
    newNonce: Number(policy.nonce),
    sandboxTxCount: state.sandbox.txCount,
  };
}

// ---------------------------------------------------------------------------
// Live Soroban RPC + Horizon Archive Transaction Verifier
// ---------------------------------------------------------------------------

async function verifyLiveTransaction(rawHash) {
  const cleanHash = String(rawHash || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanHash)) {
    dom.txVerifyResult.className = 'verifier-result ver-err';
    dom.txVerifyResult.innerHTML = `
      <div class="mono" style="color:#fca5a5;">
        Invalid transaction hash. Expected a 64-character hexadecimal Stellar Testnet tx hash.
      </div>
    `;
    return;
  }

  dom.verifyTxBtn.disabled = true;
  dom.verifyTxBtn.textContent = 'Querying RPC...';
  dom.txVerifyResult.className = 'verifier-result';
  dom.txVerifyResult.innerHTML = `
    <div class="mono" style="color: var(--cyan);">
      Calling Soroban Protocol 30 RPC <code>getTransaction(${escapeHtml(truncateMiddle(cleanHash, 10, 8))})</code>...
    </div>
  `;

  try {
    const rpcUrl = getActiveRpcUrl();
    const server = new state.sdk.rpc.Server(rpcUrl);
    const t0 = performance.now();
    const rpcRes = await server.getTransaction(cleanHash);
    const rpcMs = Math.round(performance.now() - t0);
    const explorerUrl = `${STELLAR_EXPERT_BASE}/tx/${cleanHash}`;

    if (rpcRes.status === state.sdk.rpc.Api.GetTransactionStatus.SUCCESS) {
      const returnVal = rpcRes.returnValue
        ? state.sdk.scValToNative(rpcRes.returnValue)
        : null;
      const summaryObj = {
        source: 'soroban-testnet.stellar.org (getTransaction)',
        status: rpcRes.status,
        ledger: rpcRes.ledger,
        createdAt: rpcRes.createdAt,
        returnValue: typeof returnVal === 'bigint' ? returnVal.toString() : returnVal,
        rpcLatencyMs: rpcMs,
      };
      dom.txVerifyResult.className = 'verifier-result ver-ok';
      dom.txVerifyResult.innerHTML = `
        <div class="receipt-provenance-bar is-onchain">
          <span class="receipt-provenance-badge">${PROVENANCE_ONCHAIN_LABEL}</span>
          <span class="receipt-provenance-note mono">Soroban Protocol 30 RPC · ${rpcMs}ms</span>
        </div>
        <div class="muxed-result-row">
          <span class="verdict-pill onchain">SOROBAN RPC CONFIRMED · SUCCESS</span>
          <span class="mono" style="font-size:11px;color:var(--text-muted);">${rpcMs}ms</span>
        </div>
        <div class="verifier-kv"><span class="verifier-k">RPC Endpoint</span><span class="verifier-v mono">${escapeHtml(rpcUrl)}</span></div>
        <div class="verifier-kv"><span class="verifier-k">Confirmed Ledger</span><span class="verifier-v mono">#${Number(rpcRes.ledger).toLocaleString('en-US')}</span></div>
        <div class="verifier-kv"><span class="verifier-k">Created At</span><span class="verifier-v mono">${escapeHtml(String(rpcRes.createdAt || '--'))}</span></div>
        <div class="verifier-kv"><span class="verifier-k">Explorer Proof</span><span class="verifier-v"><a href="${escapeHtml(explorerUrl)}" target="_blank" rel="noopener noreferrer">Open on Stellar Expert -&gt;</a></span></div>
        <details class="raw-details">
          <summary>Inspect RPC Response JSON</summary>
          <pre>${escapeHtml(JSON.stringify(summaryObj, null, 2))}</pre>
        </details>
      `;
      upsertOnChainVerifiedTxReceipt({
        txHash: cleanHash,
        ledger: Number(rpcRes.ledger),
        sourceLabel: `Soroban RPC getTransaction() (${rpcMs}ms)`,
        createdAt: String(rpcRes.createdAt || '--'),
        explorerUrl,
        summaryObj,
      });
      showToast(`Soroban RPC verified tx at Ledger #${rpcRes.ledger}`, 'ok');
      return;
    }

    // If NOT_FOUND on Soroban RPC (7-day rolling retention window), cross-verify on Horizon Testnet Archive!
    if (rpcRes.status === state.sdk.rpc.Api.GetTransactionStatus.NOT_FOUND) {
      const tH0 = performance.now();
      const hRes = await fetch(`${DEFAULT_HORIZON_URL}/transactions/${cleanHash}`, {
        headers: { Accept: 'application/json' },
      });
      const horizonMs = Math.round(performance.now() - tH0);

      if (hRes.ok) {
        const hData = await hRes.json();
        const oldest = state.live?.oldestLedger
          ? `#${Number(state.live.oldestLedger).toLocaleString('en-US')}`
          : '~7 days';
        const summaryObj = {
          sorobanRpc: {
            endpoint: rpcUrl,
            method: 'getTransaction',
            status: rpcRes.status,
            note: `Ledger #${hData.ledger} predates Soroban RPC 7-day rolling window (oldestLedger: ${state.live?.oldestLedger ?? 'unknown'})`,
            latencyMs: rpcMs,
          },
          horizonTestnetArchive: {
            endpoint: `${DEFAULT_HORIZON_URL}/transactions/${cleanHash}`,
            successful: hData.successful,
            ledger: hData.ledger,
            created_at: hData.created_at,
            source_account: hData.source_account,
            fee_charged_stroops: hData.fee_charged,
            operation_count: hData.operation_count,
            latencyMs: horizonMs,
          },
        };

        dom.txVerifyResult.className = `verifier-result ${hData.successful ? 'ver-ok' : 'ver-err'}`;
        dom.txVerifyResult.innerHTML = `
          ${
            hData.successful
              ? `<div class="receipt-provenance-bar is-onchain">
                  <span class="receipt-provenance-badge">${PROVENANCE_ONCHAIN_LABEL}</span>
                  <span class="receipt-provenance-note mono">Horizon Testnet Archive · Ledger #${Number(hData.ledger).toLocaleString('en-US')}</span>
                </div>`
              : ''
          }
          <div class="muxed-result-row">
            <span class="verdict-pill ${hData.successful ? 'onchain' : 'quantum'}">
              ${hData.successful ? 'CONFIRMED ON-CHAIN · TESTNET ARCHIVE' : 'FAILED ON-CHAIN'}
            </span>
            <span class="mono" style="font-size:11px;color:var(--text-muted);">RPC ${rpcMs}ms · Horizon ${horizonMs}ms</span>
          </div>
          <div class="verifier-kv">
            <span class="verifier-k">Soroban RPC getTransaction</span>
            <span class="verifier-v mono" style="color:#fbbf24;">NOT_FOUND (pruned past 7-day window; oldestLedger ${oldest})</span>
          </div>
          <div class="verifier-kv">
            <span class="verifier-k">Horizon Testnet Archive</span>
            <span class="verifier-v mono" style="color:#34d399;">successful=${String(hData.successful)} · Ledger #${Number(hData.ledger).toLocaleString('en-US')}</span>
          </div>
          <div class="verifier-kv">
            <span class="verifier-k">Timestamp (UTC)</span>
            <span class="verifier-v mono">${escapeHtml(hData.created_at)}</span>
          </div>
          <div class="verifier-kv">
            <span class="verifier-k">Fee / Source</span>
            <span class="verifier-v mono">${Number(hData.fee_charged).toLocaleString('en-US')} stroops · ${escapeHtml(truncateMiddle(hData.source_account, 7, 5))}</span>
          </div>
          <div class="verifier-kv">
            <span class="verifier-k">Explorer Proof</span>
            <span class="verifier-v"><a href="${escapeHtml(explorerUrl)}" target="_blank" rel="noopener noreferrer">View Full XDR &amp; Events on Stellar Expert -&gt;</a></span>
          </div>
          <details class="raw-details">
            <summary>Inspect Live RPC + Horizon Proof JSON</summary>
            <pre>${escapeHtml(JSON.stringify(summaryObj, null, 2))}</pre>
          </details>
        `;
        if (hData.successful) {
          upsertOnChainVerifiedTxReceipt({
            txHash: cleanHash,
            ledger: Number(hData.ledger),
            sourceLabel: `Horizon Testnet Archive (RPC ${rpcMs}ms + Horizon ${horizonMs}ms)`,
            createdAt: String(hData.created_at || '--'),
            explorerUrl,
            summaryObj,
          });
        }
        showToast(`Verified on-chain at Testnet Ledger #${hData.ledger}`, 'ok');
        return;
      }

      dom.txVerifyResult.className = 'verifier-result ver-warn';
      dom.txVerifyResult.innerHTML = `
        <div class="muxed-result-row">
          <span class="verdict-pill policy">NOT FOUND ON TESTNET</span>
          <span class="mono" style="font-size:11px;color:var(--text-muted);">${rpcMs}ms</span>
        </div>
        <div class="mono" style="color:#fde68a;font-size:11.5px;">
          Neither Soroban RPC nor Horizon Testnet found tx <code>${escapeHtml(truncateMiddle(cleanHash, 12, 8))}</code>.
        </div>
      `;
      return;
    }

    dom.txVerifyResult.className = 'verifier-result ver-err';
    dom.txVerifyResult.innerHTML = `
      <div class="verdict-pill quantum">TX STATUS: ${escapeHtml(String(rpcRes.status))}</div>
      <div class="mono" style="font-size:11.5px;color:#fca5a5;">Ledger: ${escapeHtml(String(rpcRes.ledger ?? '--'))}</div>
    `;
  } catch (err) {
    dom.txVerifyResult.className = 'verifier-result ver-err';
    dom.txVerifyResult.innerHTML = `
      <div class="verdict-pill quantum">RPC QUERY ERROR</div>
      <div class="mono" style="font-size:11.5px;color:#fca5a5;">${escapeHtml(err.message)}</div>
    `;
    showToast(`Transaction verification failed: ${err.message}`, 'err');
  } finally {
    dom.verifyTxBtn.disabled = false;
    dom.verifyTxBtn.textContent = 'Verify Live Tx on Soroban RPC';
  }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

function renderLiveTelemetry() {
  const live = state.live;
  const contractId = getActiveContractId();
  const explorerUrl = `${STELLAR_EXPERT_BASE}/contract/${contractId}`;

  dom.contractIdDisplay.textContent = truncateMiddle(contractId, 8, 8);
  dom.contractIdDisplay.title = contractId;
  dom.contractExplorerLink.href = explorerUrl;

  if (!live) return;

  dom.rpcBadge.classList.remove('mode-loading', 'mode-error');
  dom.rpcBadge.classList.add('mode-testnet');
  dom.rpcBadgeText.textContent = `TESTNET LIVE · Protocol ${live.protocolVersion} · Ledger #${Number(live.latestLedger).toLocaleString('en-US')}`;

  dom.rpcTelemetryMeta.textContent = `RPC ${live.healthStatus.toUpperCase()} · ${live.latencyMs}ms · Synced ${formatTime(live.syncedAt)} · ${live.rpcVersion ? `v${live.rpcVersion.split('-')[0]}` : 'Protocol 30'}`;

  dom.vaultBalanceValue.textContent = `${formatXlmFromStroops(live.vaultBalanceStroops)} XLM`;
  dom.vaultBalanceSub.textContent = `${live.vaultBalanceStroops.toLocaleString('en-US')} stroops · Live Native XLM SAC`;

  dom.totalSettledValue.textContent = `${formatXlmFromStroops(live.totalSettledStroops)} XLM`;
  dom.totalSettledSub.textContent = `${live.totalSettledStroops.toLocaleString('en-US')} stroops · Live get_stats()`;

  dom.txCountValue.textContent = String(live.txCount);
  dom.txCountSub.textContent = `Ledger #${Number(live.latestLedger).toLocaleString('en-US')} · 100% CAP-87 Verified`;
}

function renderAgents() {
  if (!state.sandbox) return;
  const agents = Array.from(state.sandbox.agents.values());
  const liveById = new Map((state.live?.agents || []).map((a) => [a.agentId, a]));

  dom.agentCountPill.textContent = `${agents.length} CAP-84 Agents`;
  if (!agents.length) {
    dom.agentsContainer.innerHTML = `<div class="skeleton-card">No registered CAP-84 agents found.</div>`;
    return;
  }

  dom.agentsContainer.innerHTML = agents
    .map((agent) => {
      const liveAgent = liveById.get(agent.agentId);
      const sandboxKey = state.sandboxKeys.get(agent.agentId);
      const pct =
        agent.dailyLimitStroops > 0n
          ? Math.min(
              100,
              Math.round((Number(agent.spentTodayStroops) / Number(agent.dailyLimitStroops)) * 1000) /
                10,
            )
          : 0;
      const barClass = pct >= 90 ? 'danger' : pct >= 65 ? 'warn' : '';
      const isSelected = agent.agentId === state.selectedAgentId;
      const liveNonce = liveAgent ? Number(liveAgent.nonce) : Number(agent.nonce);
      const sandboxNonce = Number(agent.nonce);
      const nonceDelta = sandboxNonce !== liveNonce;
      const liveActive = liveAgent ? liveAgent.active : true;
      const activeDelta = agent.active !== liveActive;

      return `
        <article class="agent-card ${isSelected ? 'selected' : ''} ${agent.active ? '' : 'paused'}" data-agent-id="${agent.agentId}">
          <div class="agent-head">
            <div class="agent-identity" data-action="select-agent" data-agent-id="${agent.agentId}" title="Click to select Agent #${agent.agentId}">
              <span class="agent-id-badge">#${agent.agentId}</span>
              <div>
                <div class="agent-name">${escapeHtml(agent.name)}</div>
                <div class="agent-role-tag">${escapeHtml(agent.role)}</div>
              </div>
            </div>
            <span class="status-pill ${agent.active ? 'active' : 'paused'}">
              ${agent.active ? 'ACTIVE' : 'PAUSED'}${activeDelta ? ' (SANDBOX)' : ' (LIVE)'}
            </span>
          </div>

          <div class="agent-field">
            <div class="agent-field-head">
              <span class="field-label">CAP-84 Muxed Contract Address (W...)</span>
              <button class="icon-btn" type="button" data-action="copy" data-copy="${escapeHtml(agent.muxedAddress)}" data-label="CAP-84 W... address" title="Copy W... Address">
                <svg viewBox="0 0 16 16" fill="none"><rect x="5" y="5" width="8" height="8" rx="1.5" stroke="currentColor" stroke-width="1.3"/><path d="M3 10.5V3.5C3 2.95 3.45 2.5 4 2.5H11" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></svg>
              </button>
            </div>
            <code class="field-code muxed">${escapeHtml(agent.muxedAddress)}</code>
          </div>

          <div class="agent-field">
            <div class="agent-field-head">
              <span class="field-label">Live On-Chain ML-DSA-44 PK SHA-256 (1312B)</span>
              <button class="icon-btn" type="button" data-action="copy" data-copy="${escapeHtml(agent.pqPubkeySha256)}" data-label="On-chain PQ Pubkey SHA-256" title="Copy SHA-256">
                <svg viewBox="0 0 16 16" fill="none"><rect x="5" y="5" width="8" height="8" rx="1.5" stroke="currentColor" stroke-width="1.3"/><path d="M3 10.5V3.5C3 2.95 3.45 2.5 4 2.5H11" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></svg>
              </button>
            </div>
            <code class="field-code pq">${escapeHtml(truncateMiddle(agent.pqPubkeySha256, 18, 14))}</code>
            ${
              sandboxKey
                ? `<span class="mini-metric-sub mono">Sandbox Ephemeral PK: <span style="color:#fbbf24;">${escapeHtml(sandboxKey.fingerprint.slice(0, 16))}...</span> (${sandboxKey.keygenMs}ms keygen)</span>`
                : ''
            }
          </div>

          <div class="agent-metrics-row">
            <div class="mini-metric">
              <div class="mini-metric-label">Per-Tx Limit</div>
              <div class="mini-metric-value mono">${formatXlmFromStroops(agent.perTxLimitStroops)} XLM</div>
              <div class="mini-metric-sub mono">Live on-chain</div>
            </div>
            <div class="mini-metric">
              <div class="mini-metric-label">Daily Cap</div>
              <div class="mini-metric-value mono">${formatXlmFromStroops(agent.dailyLimitStroops)} XLM</div>
              <div class="mini-metric-sub mono">86,400s window</div>
            </div>
            <div class="mini-metric">
              <div class="mini-metric-label">Replay Nonce</div>
              <div class="mini-metric-value mono">#${sandboxNonce}</div>
              <div class="mini-metric-sub mono">${nonceDelta ? `Live: #${liveNonce}` : 'Synced w/ live'}</div>
            </div>
          </div>

          <div class="spend-block">
            <div class="spend-header">
              <span class="spend-label">24h Rolling Spend ${nonceDelta ? '(Live + Sandbox)' : '(Live On-Chain)'}</span>
              <span class="spend-numbers mono">${formatXlmFromStroops(agent.spentTodayStroops)} / ${formatXlmFromStroops(agent.dailyLimitStroops)} XLM (${pct}%)</span>
            </div>
            <div class="progress-track" role="progressbar" aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100">
              <div class="progress-fill ${barClass}" style="width: ${pct}%"></div>
            </div>
          </div>

          <div class="agent-actions">
            <button
              type="button"
              class="btn-select-agent ${isSelected ? 'is-selected' : ''}"
              data-action="select-agent"
              data-agent-id="${agent.agentId}"
            >
              ${isSelected ? 'Selected Target' : 'Select for Sandbox'}
            </button>

            <button
              type="button"
              class="btn-circuit ${agent.active ? 'pause' : 'resume'}"
              data-action="toggle-agent"
              data-agent-id="${agent.agentId}"
              data-next-active="${agent.active ? 'false' : 'true'}"
            >
              ${agent.active ? 'Pause Circuit Breaker' : 'Resume Agent'}
            </button>
          </div>
        </article>
      `;
    })
    .join('');

  syncTargetSelect(agents);
}

function syncTargetSelect(agents) {
  if (!agents.length) return;
  const exists = agents.some((a) => a.agentId === state.selectedAgentId);
  if (!exists) state.selectedAgentId = agents[0].agentId;
  dom.targetAgentSelect.innerHTML = agents
    .map(
      (a) =>
        `<option value="${a.agentId}" ${a.agentId === state.selectedAgentId ? 'selected' : ''}>#${a.agentId} · ${escapeHtml(a.name)}${a.active ? '' : ' (PAUSED)'}</option>`,
    )
    .join('');
}

function renderProofPanel() {
  const d = state.deployment;
  if (!d) return;

  dom.proofContractId.textContent = d.contractId;
  dom.proofContractId.title = d.contractId;
  dom.proofWasmHash.textContent = truncateMiddle(d.wasmSha256, 14, 10);
  dom.proofWasmHash.title = d.wasmSha256;
  if (d.verification?.rustUnitTests) {
    dom.proofRustTests.textContent = d.verification.rustUnitTests;
  }
  if (d.verification?.liveTestnetE2e) {
    dom.proofE2eSummary.textContent = d.verification.liveTestnetE2e.split('(')[0].trim();
    dom.proofE2eSummary.title = d.verification.liveTestnetE2e;
  }
  if (d.verification?.githubActionsWorkflowRun) {
    dom.ciRunLink.href = d.verification.githubActionsWorkflowRun;
  }

  const txs = d.transactions || {};
  const rows = [
    {
      key: 'payX402AuthorizedMlDsa44',
      label: 'CAP-87 ML-DSA-44 pay_x402',
      sub: `Agent #${txs.payX402AuthorizedMlDsa44?.agentId ?? 101} · ${txs.payX402AuthorizedMlDsa44?.amountXlm ?? '0.5'} XLM · context "${txs.payX402AuthorizedMlDsa44?.context ?? MLDSA_CONTEXT_STRING}"`,
      highlight: true,
      tx: txs.payX402AuthorizedMlDsa44,
    },
    {
      key: 'circuitBreakerToggle',
      label: 'Circuit Breaker set_agent_active',
      sub: `Agent #${txs.circuitBreakerToggle?.agentId ?? 102} · Pause/Resume Guardrail Proof`,
      highlight: true,
      tx: txs.circuitBreakerToggle,
    },
    {
      key: 'uploadWasm',
      label: 'Upload Vault WASM',
      sub: `Ledger #${txs.uploadWasm?.ledger ?? '--'} · 13,166 bytes`,
      tx: txs.uploadWasm,
    },
    {
      key: 'deployContract',
      label: 'Deploy BellGuardVault',
      sub: `Ledger #${txs.deployContract?.ledger ?? '--'} · Contract ${truncateMiddle(d.contractId, 6, 5)}`,
      tx: txs.deployContract,
    },
    {
      key: 'init',
      label: 'Initialize Vault (init)',
      sub: `Ledger #${txs.init?.ledger ?? '--'} · Native XLM SAC Bound`,
      tx: txs.init,
    },
    {
      key: 'deposit',
      label: 'Initial Vault Deposit',
      sub: `Ledger #${txs.deposit?.ledger ?? '--'} · ${d.initialDepositXlm ?? '200'} XLM Funded`,
      tx: txs.deposit,
    },
    {
      key: 'registerAgent101',
      label: 'Register CAP-84 Agent #101',
      sub: `Ledger #${txs.registerAgent101?.ledger ?? '--'} · Research Bot · 2 XLM/tx, 10 XLM/day`,
      tx: txs.registerAgent101,
    },
    {
      key: 'registerAgent102',
      label: 'Register CAP-84 Agent #102',
      sub: `Ledger #${txs.registerAgent102?.ledger ?? '--'} · Data Fetcher · 1 XLM/tx, 5 XLM/day`,
      tx: txs.registerAgent102,
    },
  ].filter((r) => r.tx?.txHash);

  dom.proofTxTableBody.innerHTML = rows
    .map(
      (r) => `
      <tr class="${r.highlight ? 'tx-highlight' : ''}">
        <td>
          <div class="tx-op-name">${escapeHtml(r.label)}</div>
          <div class="tx-op-sub">${escapeHtml(r.sub)}</div>
        </td>
        <td class="mono" title="${escapeHtml(r.tx.txHash)}">
          ${escapeHtml(truncateMiddle(r.tx.txHash, 10, 8))}
        </td>
        <td>
          <div class="tx-actions-cell">
            <button type="button" class="btn-verify-mini" data-verify-tx="${escapeHtml(r.tx.txHash)}">
              Verify RPC
            </button>
            <a
              class="explorer-pill-link"
              href="${escapeHtml(r.tx.explorerUrl || `${STELLAR_EXPERT_BASE}/tx/${r.tx.txHash}`)}"
              target="_blank"
              rel="noopener noreferrer"
            >
              Stellar Expert -&gt;
            </a>
          </div>
        </td>
      </tr>
    `,
    )
    .join('');
}

function renderReceiptProvenanceBar(receipt) {
  const isOnChain = receipt?.provenance === 'onchain';
  if (isOnChain) {
    const note = receipt.provenanceNote || 'Broadcast on Stellar Protocol 30 Testnet · Live RPC Verified';
    return `
      <div class="receipt-provenance-bar is-onchain">
        <span class="receipt-provenance-badge">
          <svg viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <path d="M8 1.5L13.5 3.8V8.1C13.5 11.4 11.1 14 8 15C4.9 14 2.5 11.4 2.5 8.1V3.8L8 1.5Z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>
            <path d="M5.6 8.2L7.3 9.9L10.6 6.4" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
          <span>${PROVENANCE_ONCHAIN_LABEL}</span>
        </span>
        <span class="receipt-provenance-note mono">${escapeHtml(note)}</span>
      </div>
    `;
  }

  const note = receipt?.provenanceNote || 'Local Browser FIPS 204 Run · Not Broadcast to Testnet';
  return `
    <div class="receipt-provenance-bar is-simulation">
      <span class="receipt-provenance-badge">
        <svg viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <rect x="3" y="3" width="10" height="10" rx="2" stroke="currentColor" stroke-width="1.4"/>
          <path d="M6 1.5V3M10 1.5V3M6 13V14.5M10 13V14.5M1.5 6H3M1.5 10H3M13 6H14.5M13 10H14.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/>
          <circle cx="8" cy="8" r="1.6" fill="currentColor"/>
        </svg>
        <span>${PROVENANCE_SIMULATION_LABEL}</span>
      </span>
      <span class="receipt-provenance-note mono">${escapeHtml(note)}</span>
    </div>
  `;
}

function upsertLiveOnChainReceipt(live) {
  if (!live || !live.latestLedger) return;
  const contractId = live.contractId || getActiveContractId();
  const payTx = state.deployment?.transactions?.payX402AuthorizedMlDsa44 || null;
  const txHash = payTx?.txHash || '8cf11aed05734bbe5e9f934f52bd90897ff3ac7ff82126f5d5815e33a14d15f7';
  const explorerUrl = payTx?.explorerUrl || `${STELLAR_EXPERT_BASE}/tx/${txHash}`;
  const agent101 = live.agents?.find((a) => a.agentId === 101) || null;

  const card = {
    id: 'onchain-live-x402-proof',
    timestamp: live.syncedAt || new Date().toISOString(),
    provenance: 'onchain',
    provenanceNote: `Live Protocol ${live.protocolVersion} RPC · Ledger #${Number(live.latestLedger).toLocaleString('en-US')}`,
    verdict: 'onchain',
    verdictPill: 'LIVE TESTNET STATE · CAP-87 SETTLED',
    title: 'Verified On-Chain CAP-87 ML-DSA-44 x402 Settlement & Vault State',
    durationMs: live.latencyMs,
    txHash,
    explorerUrl,
    stages: [
      {
        dot: 'dot-ok',
        label: '1. Live RPC State',
        detail: `Queried <code>${escapeHtml(live.rpcUrl)}</code> at Ledger <code class="mono">#${Number(live.latestLedger).toLocaleString('en-US')}</code> (Protocol <code class="mono">v${live.protocolVersion}</code>) — Vault SAC Balance <code class="mono">${formatXlmFromStroops(live.vaultBalanceStroops)} XLM</code> · On-Chain Settled <code class="mono">${formatXlmFromStroops(live.totalSettledStroops)} XLM</code> (<code class="mono">${live.txCount}</code> tx).`,
      },
      {
        dot: 'dot-cyan',
        label: '2. CAP-84 Agent #101',
        detail: agent101
          ? `Live <code>get_agent(101)</code>: Muxed <code class="mono">${escapeHtml(truncateMiddle(agent101.muxedAddress, 10, 6))}</code> · <code class="mono">${agent101.pqPubkeyLength}B</code> ML-DSA-44 PK SHA-256 <code class="mono">${escapeHtml(truncateMiddle(agent101.pqPubkeySha256, 12, 8))}</code> · Nonce <code class="mono">#${agent101.nonce.toString()}</code> · Active <code class="mono">${String(agent101.active)}</code>.`
          : `Live contract <code>${escapeHtml(truncateMiddle(contractId, 8, 6))}</code> verified on Stellar Protocol 30 Testnet.`,
      },
      {
        dot: 'dot-ok',
        label: '3. Broadcast CAP-87 Tx',
        detail: `Real Testnet <code>pay_x402</code> (<code class="mono">${escapeHtml(String(payTx?.amountXlm || '0.5'))} XLM</code>, context <code class="mono">${escapeHtml(String(payTx?.context || MLDSA_CONTEXT_STRING))}</code>) verified natively by Soroban host <code>env.crypto().ml_dsa_44_verify()</code>.`,
      },
    ],
    rawTrace: {
      provenance: PROVENANCE_ONCHAIN_LABEL,
      testnetBroadcast: true,
      rpcUrl: live.rpcUrl,
      rpcLatencyMs: live.latencyMs,
      protocolVersion: live.protocolVersion,
      latestLedger: live.latestLedger,
      contractId,
      vaultBalanceXlm: formatXlmFromStroops(live.vaultBalanceStroops),
      totalSettledXlm: formatXlmFromStroops(live.totalSettledStroops),
      onChainTxCount: live.txCount,
      verifiedPayX402TxHash: txHash,
      explorerUrl,
      agent101LiveState: agent101
        ? {
            muxedAddress: agent101.muxedAddress,
            pqPubkeyLength: agent101.pqPubkeyLength,
            pqPubkeySha256: agent101.pqPubkeySha256,
            nonce: Number(agent101.nonce),
            spentTodayXlm: formatXlmFromStroops(agent101.spentTodayStroops),
            active: agent101.active,
          }
        : null,
    },
  };

  const existingIdx = state.receipts.findIndex((r) => r.id === card.id);
  if (existingIdx >= 0) {
    state.receipts[existingIdx] = card;
  } else {
    state.receipts.push(card);
  }
  renderReceipts();
}

function upsertOnChainVerifiedTxReceipt({ txHash, ledger, sourceLabel, createdAt, explorerUrl, summaryObj }) {
  const card = {
    id: `onchain-tx-${txHash}`,
    timestamp: new Date().toISOString(),
    provenance: 'onchain',
    provenanceNote: `Confirmed Ledger #${Number(ledger).toLocaleString('en-US')} · ${sourceLabel}`,
    verdict: 'onchain',
    verdictPill: 'ON-CHAIN TX CONFIRMED · TESTNET',
    title: `Live Testnet Transaction Proof (${truncateMiddle(txHash, 10, 8)})`,
    durationMs: summaryObj?.rpcLatencyMs ?? summaryObj?.sorobanRpc?.latencyMs ?? null,
    txHash,
    explorerUrl,
    stages: [
      {
        dot: 'dot-ok',
        label: '1. Live Verification',
        detail: `Confirmed on real Stellar Testnet via <code>${escapeHtml(sourceLabel)}</code> at Ledger <code class="mono">#${Number(ledger).toLocaleString('en-US')}</code> (UTC <code class="mono">${escapeHtml(createdAt)}</code>).`,
      },
      {
        dot: 'dot-cyan',
        label: '2. Vault Contract',
        detail: `Contract <code class="mono">${escapeHtml(getActiveContractId())}</code> — authentic broadcast transaction verifiable independently on Stellar Expert.`,
      },
    ],
    rawTrace: {
      provenance: PROVENANCE_ONCHAIN_LABEL,
      testnetBroadcast: true,
      txHash,
      ledger,
      explorerUrl,
      verification: summaryObj,
    },
  };

  const existingIdx = state.receipts.findIndex((r) => r.id === card.id);
  if (existingIdx >= 0) {
    state.receipts.splice(existingIdx, 1);
  }
  state.receipts.unshift(card);
  renderReceipts();
}

function renderReceipts() {
  dom.receiptCountPill.textContent = `${state.receipts.length} ${state.receipts.length === 1 ? 'Event' : 'Events'}`;

  if (!state.receipts.length) {
    dom.receiptStream.innerHTML = `
      <div class="empty-stream">
        <div class="empty-icon" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none"><path d="M12 3L20 6.5V12.5C20 17.2 16.6 21 12 22.5C7.4 21 4 17.2 4 12.5V6.5L12 3Z" stroke="currentColor" stroke-width="1.5"/><path d="M9 12L11 14L15.5 9.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
        </div>
        <div class="empty-title">Audit Stream Ready — Live On-Chain Proof &amp; Browser Simulation</div>
        <p class="empty-sub">Click <strong>Sync Live Testnet</strong> to inspect live <strong>ON-CHAIN VERIFIED STATE</strong>, or click any scenario button above to run local FIPS 204 checks stamped <strong>IN-BROWSER CAP-87 CRYPTO SIMULATION</strong>.</p>
      </div>
    `;
    return;
  }

  dom.receiptStream.innerHTML = state.receipts
    .map((r) => {
      const provenanceBarHtml = renderReceiptProvenanceBar(r);

      if (r.verdict === 'onchain') {
        const stagesHtml = (r.stages || [])
          .map(
            (st) => `
              <div class="trace-row">
                <div class="trace-stage"><span class="dot ${escapeHtml(st.dot || 'dot-ok')}"></span>${escapeHtml(st.label)}</div>
                <div class="trace-detail">${st.detail}</div>
              </div>
            `,
          )
          .join('');

        return `
          <article class="receipt-card verdict-onchain" data-provenance="onchain">
            ${provenanceBarHtml}
            <div class="receipt-head">
              <div class="receipt-head-left">
                <span class="verdict-pill onchain">${escapeHtml(r.verdictPill || 'LIVE TESTNET VERIFIED')}</span>
                <span class="receipt-title">${escapeHtml(r.title)}</span>
              </div>
              <span class="receipt-time mono">${formatTime(r.timestamp)}${r.durationMs !== null && r.durationMs !== undefined ? ` · ${r.durationMs}ms` : ''}</span>
            </div>
            <div class="trace-list">${stagesHtml}</div>
            ${
              r.txHash
                ? `<div class="onchain-proof-bar">
                    <span class="onchain-proof-text mono">TESTNET TX: ${escapeHtml(truncateMiddle(r.txHash, 14, 10))}</span>
                    <div class="onchain-proof-actions">
                      <button type="button" class="btn-verify-mini" data-verify-tx="${escapeHtml(r.txHash)}">Verify RPC</button>
                      <a class="explorer-pill-link" href="${escapeHtml(r.explorerUrl || `${STELLAR_EXPERT_BASE}/tx/${r.txHash}`)}" target="_blank" rel="noopener noreferrer">Stellar Expert -&gt;</a>
                    </div>
                  </div>`
                : ''
            }
            <details class="raw-details">
              <summary>Inspect Live On-Chain Verification Telemetry JSON</summary>
              <pre>${escapeHtml(JSON.stringify(r.rawTrace, null, 2))}</pre>
            </details>
          </article>
        `;
      }

      if (r.verdict === 'info') {
        return `
          <article class="receipt-card verdict-info" data-provenance="simulation">
            ${provenanceBarHtml}
            <div class="receipt-head">
              <div class="receipt-head-left">
                <span class="verdict-pill info">SANDBOX CIRCUIT BREAKER</span>
                <span class="receipt-title">${escapeHtml(r.title)}</span>
              </div>
              <span class="receipt-time mono">${formatTime(r.timestamp)}</span>
            </div>
            <div class="receipt-summary">${escapeHtml(r.summary)}</div>
          </article>
        `;
      }

      if (r.verdict === 'benchmark') {
        return `
          <article class="receipt-card verdict-benchmark" data-provenance="simulation">
            ${provenanceBarHtml}
            <div class="receipt-head">
              <div class="receipt-head-left">
                <span class="verdict-pill benchmark">CAP-87 LIVE BROWSER BENCHMARK</span>
                <span class="receipt-title">${escapeHtml(r.title)}</span>
              </div>
              <span class="receipt-time mono">${formatTime(r.timestamp)} · ${r.durationMs}ms</span>
            </div>
            <div class="trace-list">
              <div class="trace-row">
                <div class="trace-stage"><span class="dot dot-warn"></span>Ed25519 Baseline</div>
                <div class="trace-detail"><code>32B PK · 64B Sig</code> (Shor-vulnerable) — 10x Sign <code class="mono">${escapeHtml(r.edSignAvg)} ms/op</code> · 10x Verify <code class="mono">${escapeHtml(r.edVerifyAvg)} ms/op</code></div>
              </div>
              <div class="trace-row">
                <div class="trace-stage"><span class="dot dot-ok"></span>FIPS 204 ML-DSA-44</div>
                <div class="trace-detail"><code>1312B PK · 2420B Sig</code> (NIST Level 2 PQ, context <code class="mono">${MLDSA_CONTEXT_STRING}</code>) — Keygen <code class="mono">${escapeHtml(r.pqKeygenMs)} ms</code> · 10x Sign <code class="mono">${escapeHtml(r.pqSignAvg)} ms/op</code> · 10x Verify <code class="mono">${escapeHtml(r.pqVerifyAvg)} ms/op</code> (<code class="mono">~${r.pqVerifyOpsSec} verifies/s</code>)</div>
              </div>
            </div>
            <details class="raw-details">
              <summary>Inspect 10x CAP-87 Benchmark Raw Timings &amp; Footprint Comparison JSON</summary>
              <pre>${escapeHtml(JSON.stringify(r.rawTrace, null, 2))}</pre>
            </details>
          </article>
        `;
      }

      const verdictPillText =
        r.verdict === 'settled'
          ? 'SIMULATION SETTLED · x402 UNLOCKED'
          : r.verdict === 'quantum'
            ? 'BLOCKED · CAP-87 QUANTUM GUARD'
            : 'BLOCKED · POLICY GUARD';

      const step1Text = `<code>GET ${escapeHtml(r.endpoint)}</code> -&gt; <strong>HTTP 402 Payment Required</strong> · Amount <code class="mono">${formatXlmFromStroops(r.amountStroops)} XLM</code> -&gt; Merchant <code class="mono">${escapeHtml(truncateMiddle(r.merchant, 7, 5))}</code> · Resource SHA-256 <code class="mono">${escapeHtml(truncateMiddle(r.resourceHash, 10, 6))}</code>`;

      const step2Text = `Agent <code class="mono">#${r.agentId}</code> (<code class="mono">${escapeHtml(truncateMiddle(r.muxedAddress, 8, 6))}</code>) · 160B Payload · 2,420B ML-DSA-44 Sig (<code class="mono">${r.signMs}ms</code>) · Submitted Nonce <code class="mono">#${r.submittedNonce}</code>${r.tampered ? ' · <strong style="color:#f87171">BYTE[0] FLIPPED (^= 0xff)</strong>' : ''} · Sig <span class="muted mono">${escapeHtml(r.signaturePreview)}</span>`;

      const step3Text = r.settled
        ? `Policy guards passed &amp; real <code>ml_dsa44.verify()</code> returned <strong style="color:#34d399">true</strong> (<code class="mono">${r.verifyMs}ms</code>, context <code class="mono">${MLDSA_CONTEXT_STRING}</code>). Sandbox nonce incremented to <code class="mono">#${r.newNonce}</code>.`
        : `Rejected before transfer: <strong style="color:${r.verdict === 'quantum' ? '#f87171' : '#fbbf24'}">${escapeHtml(r.errorCode)}</strong> — ${escapeHtml(r.errorDetail)}${r.verifyMs !== null ? ` (real <code>ml_dsa44.verify()</code> = <code>false</code> in <code class="mono">${r.verifyMs}ms</code>)` : ''}`;

      const step4Html = r.settled
        ? `<pre class="unlocked-box">${escapeHtml(JSON.stringify(r.unlockedResponse, null, 2))}</pre>`
        : `<div class="trace-detail"><strong style="color:#f87171">HTTP 402 Payment Denied</strong> — Vault funds untouched; nonce remains <code class="mono">#${r.expectedNonce}</code>; zero XLM leaked.</div>`;

      return `
        <article class="receipt-card verdict-${r.verdict}" data-provenance="simulation">
          ${provenanceBarHtml}
          <div class="receipt-head">
            <div class="receipt-head-left">
              <span class="verdict-pill ${r.verdict}">${verdictPillText}</span>
              <span class="receipt-title">${escapeHtml(r.title)}</span>
            </div>
            <span class="receipt-time mono">${formatTime(r.timestamp)} · ${r.durationMs}ms</span>
          </div>

          <div class="trace-list">
            <div class="trace-row">
              <div class="trace-stage"><span class="dot dot-cyan"></span>1. HTTP 402 Challenge</div>
              <div class="trace-detail">${step1Text}</div>
            </div>
            <div class="trace-row">
              <div class="trace-stage"><span class="dot ${r.tampered ? 'dot-fail' : 'dot-cyan'}"></span>2. FIPS 204 Sign</div>
              <div class="trace-detail">${step2Text}</div>
            </div>
            <div class="trace-row">
              <div class="trace-stage"><span class="dot ${r.settled ? 'dot-ok' : r.verdict === 'quantum' ? 'dot-fail' : 'dot-warn'}"></span>3. Policy + Verify</div>
              <div class="trace-detail">${step3Text}</div>
            </div>
            <div class="trace-row">
              <div class="trace-stage"><span class="dot ${r.settled ? 'dot-ok' : 'dot-fail'}"></span>4. x402 Response</div>
              <div class="trace-detail">${step4Html}</div>
            </div>
          </div>

          ${
            r.sandboxReceiptDigest
              ? `<div class="sandbox-digest-bar">
                  <span class="sandbox-digest-text mono">LOCAL DIGEST: ${escapeHtml(r.sandboxReceiptDigest)}</span>
                  <span class="provenance-pill provenance-simulation">${PROVENANCE_SIMULATION_LABEL} · NOT BROADCAST</span>
                </div>`
              : ''
          }

          <details class="raw-details">
            <summary>Inspect Exact 160-Byte Payload &amp; ML-DSA-44 Cryptographic Trace JSON</summary>
            <pre>${escapeHtml(JSON.stringify(r.rawTrace, null, 2))}</pre>
          </details>
        </article>
      `;
    })
    .join('');
}

// ---------------------------------------------------------------------------
// CAP-84 W... Muxed Address Explorer Widget Handlers
// ---------------------------------------------------------------------------

function updateMuxedEncoder() {
  if (!state.sdk) return;
  const contractId = dom.muxedContractInput.value.trim();
  const rawAgentId = dom.muxedAgentIdInput.value.trim();

  try {
    if (!/^\d+$/.test(rawAgentId)) {
      throw new TypeError('agent_id must be a non-negative base-10 unsigned 64-bit integer');
    }
    const encoded = encodeAgentMuxedContract(contractId, BigInt(rawAgentId));
    dom.muxedEncodeOutput.classList.remove('is-error');
    dom.muxedEncodedValue.textContent = encoded.muxedAddress;
    dom.muxedRawHex.innerHTML =
      `<span class="field-label">40B Payload:</span> ` +
      `<span class="bytes-contract" title="32-byte Contract Hash [0..32]">${encoded.rawContractHex}</span>` +
      `<span class="bytes-agent" title="8-byte u64 BE agent_id [32..40]">${encoded.agentIdHex}</span>`;
    dom.copyMuxedBtn.disabled = false;
    dom.sendToDecoderBtn.disabled = false;
  } catch (err) {
    dom.muxedEncodeOutput.classList.add('is-error');
    dom.muxedEncodedValue.textContent = err.message;
    dom.muxedRawHex.textContent = '';
    dom.copyMuxedBtn.disabled = true;
    dom.sendToDecoderBtn.disabled = true;
  }
}

function updateMuxedDecoder() {
  if (!state.sdk) return;
  const input = dom.muxedDecodeInput.value.trim();
  const liveVaultId = getActiveContractId();

  try {
    const decoded = decodeAgentMuxedContract(input);
    const matchesLive = decoded.contractId === liveVaultId;

    dom.muxedDecodeOutput.classList.remove('is-error');
    dom.decodedContractId.textContent = decoded.contractId;
    dom.decodedAgentId.textContent = decoded.agentId.toString();
    dom.decodedTargetCheck.textContent = matchesLive
      ? 'VALID — Targets Live BellGuard Vault Contract'
      : 'MISMATCH — Would trigger WrongVaultTarget (#11)';
    dom.decodedTargetCheck.style.color = matchesLive ? '#34d399' : '#fbbf24';

    dom.decodeMatchPill.className = `kpi-tag ${matchesLive ? 'tag-emerald' : 'tag-amber'}`;
    dom.decodeMatchPill.textContent = matchesLive ? 'VAULT MATCH' : 'OTHER CONTRACT';
  } catch (err) {
    dom.muxedDecodeOutput.classList.add('is-error');
    dom.decodedContractId.textContent = '--';
    dom.decodedAgentId.textContent = '--';
    dom.decodedTargetCheck.textContent = err.message;
    dom.decodedTargetCheck.style.color = '#fca5a5';
    dom.decodeMatchPill.className = 'kpi-tag tag-amber';
    dom.decodeMatchPill.textContent = 'INVALID STRKEY';
  }
}

// ---------------------------------------------------------------------------
// Pipeline Indicator & Interactive Scenario Runner
// ---------------------------------------------------------------------------

function resetPipeline() {
  if (state.pipelineTimer) {
    clearInterval(state.pipelineTimer);
    state.pipelineTimer = null;
  }
  dom.pipeSteps.forEach((el) => el.classList.remove('is-active', 'is-done', 'is-blocked'));
}

function setPipelineStep(step) {
  dom.pipeSteps.forEach((el) => {
    const n = Number(el.dataset.step);
    el.classList.remove('is-active', 'is-done', 'is-blocked');
    if (n < step) el.classList.add('is-done');
    else if (n === step) el.classList.add('is-active');
  });
}

function finishPipeline(settled) {
  if (state.pipelineTimer) {
    clearInterval(state.pipelineTimer);
    state.pipelineTimer = null;
  }
  dom.pipeSteps.forEach((el) => {
    const n = Number(el.dataset.step);
    el.classList.remove('is-active', 'is-done', 'is-blocked');
    if (settled) {
      el.classList.add('is-done');
    } else if (n <= 2) {
      el.classList.add('is-done');
    } else {
      el.classList.add('is-blocked');
    }
  });
}

async function runSandboxScenario(scenario) {
  if (state.busyScenario || !state.sandbox) return;
  const agentId = Number(dom.targetAgentSelect.value || state.selectedAgentId || 101);
  const agent = state.sandbox.agents.get(agentId);
  const keyPair = state.sandboxKeys.get(agentId);
  if (!agent || !keyPair) {
    showToast(`Agent #${agentId} not initialized`, 'err');
    return;
  }

  state.busyScenario = scenario;
  dom.scenarioButtons.forEach((btn) => {
    btn.disabled = true;
    btn.classList.toggle('is-running', btn.dataset.scenario === scenario);
  });

  const startedAt = performance.now();
  try {
    // Stage 1: Construct authentic x402 HTTP 402 Payment Required challenge
    setPipelineStep(1);
    const contractId = getActiveContractId();
    const endpoint = `/api/x402/intel?scenario=${encodeURIComponent(scenario)}&agent=${agentId}&ts=${Date.now()}`;
    const resourceUrl = `https://bellguard.stellar.local${endpoint}`;
    const resourceHashBytes = await sha256Bytes(resourceUrl);
    const resourceHashHex = bytesToHex(resourceHashBytes);

    let merchantAddress = agent.allowedMerchants[0] || getActiveMerchant();
    let amountStroops = X402_INTEL_PRICE_STROOPS; // 0.5 XLM
    let submittedNonce = agent.nonce;
    let tampered = false;

    if (scenario === 'over_per_tx_limit') {
      amountStroops = agent.perTxLimitStroops + 10_000_000n; // +1 XLM above per-tx cap
    } else if (scenario === 'rogue_merchant') {
      merchantAddress = getActiveRogueMerchant();
    } else if (scenario === 'tampered_mldsa_sig') {
      tampered = true;
    } else if (scenario === 'replay_nonce') {
      // If agent already has nonce >= 1, replay previous consumed nonce (nonce - 1); otherwise send out-of-order nonce + 1
      submittedNonce = agent.nonce > 0n ? agent.nonce - 1n : 1n;
    }

    // Stage 2: Build exact 160-byte domain-separated payload & REAL ML-DSA-44 sign in browser
    setPipelineStep(2);
    const { payload, payloadHex, parts } = await buildX402SigningPayload({
      networkPassphrase: NETWORK_PASSPHRASE,
      contractId,
      merchantAddress,
      agentId,
      amountStroops,
      nonce: submittedNonce,
      resourceHash: resourceHashBytes,
    });

    const tSign0 = performance.now();
    const rawSig = state.mlDsa44.sign(payload, keyPair.secretKey, { context: MLDSA_CONTEXT });
    const signMs = Math.round((performance.now() - tSign0) * 10) / 10;

    const submissionSig = new Uint8Array(rawSig);
    if (tampered) {
      submissionSig[0] ^= 0xff; // Flip 1 byte inside the 2,420-byte FIPS 204 signature
    }

    // Stage 3: Execute deterministic policy checks + REAL ML-DSA-44 verify
    setPipelineStep(3);
    const expectedNonceBefore = Number(agent.nonce);
    const result = await evaluateSandboxPayX402({
      agentMuxed: agent.muxedAddress,
      merchantAddress,
      amountStroops,
      nonce: submittedNonce,
      resourceHash: resourceHashBytes,
      pqSignature: submissionSig,
    });

    // Stage 4: Build HTTP 200 unlocked intelligence JSON or HTTP 402 rejection receipt
    finishPipeline(result.ok);
    const durationMs = Math.round(performance.now() - startedAt);
    const meta = SCENARIO_META[scenario] || { label: scenario, guardType: 'policy' };

    const unlockedResponse = result.ok
      ? {
          ok: true,
          unlocked: true,
          executionMode: 'in-browser-fips204-sandbox',
          resource: endpoint,
          intelligence: {
            title: 'Stellar Protocol 30 ("Bell") Quantum-Safe Agent Treasury Feed',
            generatedAt: new Date().toISOString(),
            protocolVersion: 30,
            activeCapabilities: [
              'CAP-87 Native Host ML-DSA-44 Verification (NIST FIPS 204)',
              'CAP-84 Muxed Contract Sub-Account Routing (W...)',
              'SAC Native XLM Atomic Micro-Settlement',
            ],
            signal: {
              pair: 'XLM/USDC',
              liquidityHealth: 'OPTIMAL',
              recommendedAgentFeeStroops: '100000',
              quantumThreatPosture: 'POST_QUANTUM_HARDENED_FIPS_204',
            },
          },
        }
      : null;

    const verdict = result.ok
      ? 'settled'
      : result.category === 'cap87-crypto'
        ? 'quantum'
        : 'policy';

    const receipt = {
      id: `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
      timestamp: new Date().toISOString(),
      provenance: 'simulation',
      provenanceNote: 'Local FIPS 204 Run · Not Broadcast to Testnet',
      scenario,
      title: meta.label,
      verdict,
      settled: result.ok,
      agentId,
      muxedAddress: agent.muxedAddress,
      merchant: merchantAddress,
      amountStroops: amountStroops.toString(),
      endpoint,
      resourceHash: resourceHashHex,
      submittedNonce: Number(submittedNonce),
      expectedNonce: expectedNonceBefore,
      newNonce: result.newNonce ?? expectedNonceBefore,
      tampered,
      signMs,
      verifyMs: result.verifyMs,
      signaturePreview: `${bytesToHex(submissionSig.subarray(0, 14))}...`,
      errorCode: result.errorCode || '',
      errorDetail: result.errorDetail || '',
      sandboxReceiptDigest: result.sandboxReceiptDigest || '',
      unlockedResponse,
      durationMs,
      rawTrace: {
        provenance: PROVENANCE_SIMULATION_LABEL,
        executionEnvironment: 'IN_BROWSER_NIST_FIPS_204_SANDBOX',
        testnetBroadcast: false,
        algorithm: 'ML-DSA-44 (NIST FIPS 204)',
        context: MLDSA_CONTEXT_STRING,
        contractId,
        agentId,
        agentMuxedAddress: agent.muxedAddress,
        merchantAddress,
        amountStroops: amountStroops.toString(),
        amountXlm: formatXlmFromStroops(amountStroops),
        submittedNonce: Number(submittedNonce),
        expectedNonceBefore,
        tamperedByte0: tampered,
        payloadBytes: payload.length,
        payloadLayout160B: {
          '[0..32] network_id_sha256': parts.networkIdHex,
          '[32..64] contract_xdr_sha256': parts.contractXdrHashHex,
          '[64..96] merchant_xdr_sha256': parts.merchantXdrHashHex,
          '[96..104] agent_id_u64_be': agentId,
          '[104..120] amount_i128_be': amountStroops.toString(),
          '[120..128] nonce_u64_be': Number(submittedNonce),
          '[128..160] resource_hash_sha256': parts.resourceHashHex,
        },
        payloadHex,
        signatureBytes: submissionSig.length,
        signatureFirst64BytesHex: bytesToHex(submissionSig.subarray(0, 64)),
        timingsMs: {
          mlDsa44Sign: signMs,
          mlDsa44Verify: result.verifyMs,
          totalScenario: durationMs,
        },
        verdict: result.ok
          ? { settled: true, sandboxReceiptDigest: result.sandboxReceiptDigest }
          : { settled: false, errorCode: result.errorCode, errorDetail: result.errorDetail },
      },
    };

    state.receipts.unshift(receipt);
    renderReceipts();
    renderAgents();

    if (result.ok) {
      showToast(
        `Sandbox x402 settled (${formatXlmFromStroops(amountStroops)} XLM) · ML-DSA-44 sign ${signMs}ms / verify ${result.verifyMs}ms`,
        'ok',
      );
    } else if (verdict === 'quantum') {
      showToast(`CAP-87 Quantum Guard: real ml_dsa44.verify() rejected tampered signature`, 'err');
    } else {
      showToast(`Policy Guard blocked request: ${result.errorCode}`, 'warn');
    }
  } catch (err) {
    finishPipeline(false);
    showToast(`Sandbox execution error: ${err.message}`, 'err');
  } finally {
    state.busyScenario = null;
    dom.scenarioButtons.forEach((btn) => {
      btn.disabled = false;
      btn.classList.remove('is-running');
    });
  }
}

function toggleSandboxCircuitBreaker(agentId, nextActive) {
  if (!state.sandbox) return;
  const agent = state.sandbox.agents.get(Number(agentId));
  if (!agent) return;

  agent.active = Boolean(nextActive);
  state.receipts.unshift({
    id: `cb-${Date.now()}`,
    timestamp: new Date().toISOString(),
    provenance: 'simulation',
    provenanceNote: 'Local Sandbox Policy Toggle · Not Broadcast to Testnet',
    verdict: 'info',
    title: `Agent #${agent.agentId} (${agent.name}) ${agent.active ? 'Resumed' : 'Paused via Circuit Breaker'} (Sandbox)`,
    summary: agent.active
      ? `Sandbox policy active=true restored for Agent #${agent.agentId}. Valid x402 payments may now settle.`
      : `Sandbox emergency circuit breaker engaged (active=false). Running any x402 scenario on Agent #${agent.agentId} will now fail with AgentPaused (#4).`,
  });

  renderAgents();
  renderReceipts();
  showToast(
    `Sandbox Agent #${agent.agentId} ${agent.active ? 'resumed' : 'paused (will reject with AgentPaused #4)'}`,
    agent.active ? 'ok' : 'warn',
  );
}

async function runCap87BrowserBenchmark() {
  if (state.busyBenchmark || !state.mlDsa44 || !state.sdk) return;
  state.busyBenchmark = true;
  dom.runBenchmarkBtn.disabled = true;
  dom.runBenchmarkBtnText.textContent = 'Running 10x ML-DSA-44 Sign + Verify...';
  dom.benchStatusPill.classList.remove('is-done');
  dom.benchStatusPill.textContent = 'Measuring 10x live rounds...';

  // Yield a frame so UI state updates cleanly before synchronous lattice operations
  await new Promise((resolve) => {
    requestAnimationFrame(() => setTimeout(resolve, 0));
  });

  const wallStart = performance.now();
  try {
    const contractId = getActiveContractId();
    const merchantAddress = getActiveMerchant();
    const agentId = Number(dom.targetAgentSelect.value || state.selectedAgentId || 101);

    // 1. Pre-build 10 distinct 160-byte domain-separated Soroban x402 payloads (nonces 0..9)
    const payloads = [];
    for (let i = 0; i < BENCHMARK_ITERATIONS; i += 1) {
      const resourceHash = await sha256Bytes(
        `https://bellguard.stellar.local/api/x402/bench?agent=${agentId}&iter=${i}`,
      );
      const built = await buildX402SigningPayload({
        networkPassphrase: NETWORK_PASSPHRASE,
        contractId,
        merchantAddress,
        agentId,
        amountStroops: X402_INTEL_PRICE_STROOPS,
        nonce: BigInt(i),
        resourceHash,
      });
      if (built.payload.length !== X402_PAYLOAD_BYTES) {
        throw new Error(`Expected ${X402_PAYLOAD_BYTES}B payload, got ${built.payload.length}B`);
      }
      payloads.push(built.payload);
    }

    // 2. Measure Classical Ed25519 (32B PK / 64B Sig) 10x Sign + 10x Verify over exact 160B payloads
    const edKp = state.sdk.Keypair.random();
    if (edKp.rawPublicKey().length !== ED25519_PUBLIC_KEY_BYTES) {
      throw new Error(`Unexpected Ed25519 PK length: ${edKp.rawPublicKey().length}`);
    }

    const edSigs = new Array(BENCHMARK_ITERATIONS);
    const tEdSign0 = performance.now();
    for (let i = 0; i < BENCHMARK_ITERATIONS; i += 1) {
      const sig = toUint8Array(edKp.sign(payloads[i]));
      if (sig.length !== ED25519_SIGNATURE_BYTES) {
        throw new Error(`Unexpected Ed25519 signature length: ${sig.length}`);
      }
      edSigs[i] = sig;
    }
    const edSignTotalMs = performance.now() - tEdSign0;

    const tEdVerify0 = performance.now();
    for (let i = 0; i < BENCHMARK_ITERATIONS; i += 1) {
      const ok = edKp.verify(payloads[i], edSigs[i]);
      if (!ok) throw new Error(`Ed25519 verification failed at round ${i}`);
    }
    const edVerifyTotalMs = performance.now() - tEdVerify0;

    // 3. Measure NIST FIPS 204 ML-DSA-44 (1312B PK / 2560B SK / 2420B Sig) Keygen + 10x Sign + 10x Verify
    const pqSeed = crypto.getRandomValues(new Uint8Array(32));
    const tPqKg0 = performance.now();
    const pqKp = state.mlDsa44.keygen(pqSeed);
    const pqKeygenMs = performance.now() - tPqKg0;

    if (
      pqKp.publicKey.length !== MLDSA44_PUBLIC_KEY_BYTES ||
      pqKp.secretKey.length !== MLDSA44_SK_BYTES
    ) {
      throw new Error(
        `Unexpected ML-DSA-44 key lengths: ${pqKp.publicKey.length}/${pqKp.secretKey.length}`,
      );
    }

    const pqSigs = new Array(BENCHMARK_ITERATIONS);
    const pqSignRoundsMs = [];
    let pqSignTotalMs = 0;
    for (let i = 0; i < BENCHMARK_ITERATIONS; i += 1) {
      const t0 = performance.now();
      const sig = state.mlDsa44.sign(payloads[i], pqKp.secretKey, { context: MLDSA_CONTEXT });
      const dt = performance.now() - t0;
      if (sig.length !== MLDSA44_SIGNATURE_BYTES) {
        throw new Error(`Unexpected ML-DSA-44 signature length: ${sig.length}`);
      }
      pqSigs[i] = sig;
      pqSignTotalMs += dt;
      pqSignRoundsMs.push(Math.round(dt * 100) / 100);
    }

    const pqVerifyRoundsMs = [];
    let pqVerifyTotalMs = 0;
    for (let i = 0; i < BENCHMARK_ITERATIONS; i += 1) {
      const t0 = performance.now();
      const ok = state.mlDsa44.verify(pqSigs[i], payloads[i], pqKp.publicKey, {
        context: MLDSA_CONTEXT,
      });
      const dt = performance.now() - t0;
      if (!ok) throw new Error(`ML-DSA-44 verification failed at round ${i}`);
      pqVerifyTotalMs += dt;
      pqVerifyRoundsMs.push(Math.round(dt * 100) / 100);
    }

    // 4. Negative tamper sanity check (1 flipped byte must return false)
    const tamperedSig = new Uint8Array(pqSigs[0]);
    tamperedSig[0] ^= 0xff;
    const tamperRejected = !state.mlDsa44.verify(tamperedSig, payloads[0], pqKp.publicKey, {
      context: MLDSA_CONTEXT,
    });
    if (!tamperRejected) {
      throw new Error('ML-DSA-44 negative tamper check unexpectedly passed');
    }

    const edSignAvg = (edSignTotalMs / BENCHMARK_ITERATIONS).toFixed(2);
    const edVerifyAvg = (edVerifyTotalMs / BENCHMARK_ITERATIONS).toFixed(2);
    const pqSignAvgNum = pqSignTotalMs / BENCHMARK_ITERATIONS;
    const pqVerifyAvgNum = pqVerifyTotalMs / BENCHMARK_ITERATIONS;
    const pqSignAvg = pqSignAvgNum.toFixed(2);
    const pqVerifyAvg = pqVerifyAvgNum.toFixed(2);
    const pqKeygenFmt = pqKeygenMs.toFixed(1);
    const pqVerifyOpsSec = Math.round(1000 / Math.max(pqVerifyAvgNum, 0.01)).toLocaleString('en-US');
    const wallMs = Math.round((performance.now() - wallStart) * 10) / 10;
    const pkFingerprint = (await sha256Hex(pqKp.publicKey)).slice(0, 16);

    dom.benchEdSign.textContent = `${edSignAvg} ms/op`;
    dom.benchEdVerify.textContent = `${edVerifyAvg} ms/op`;
    dom.benchPqSign.textContent = `${pqSignAvg} ms/op`;
    dom.benchPqVerify.textContent = `${pqVerifyAvg} ms/op`;
    dom.benchStatusPill.textContent = `10/10 PASS · ${wallMs}ms total`;
    dom.benchStatusPill.classList.add('is-done');
    dom.benchSummaryBar.innerHTML =
      `<span><strong>Live Result (${BENCHMARK_ITERATIONS}x 160B Payloads):</strong> ` +
      `ML-DSA-44 Keygen <code>${pqKeygenFmt} ms</code> · Sign <code>${pqSignAvg} ms/op</code> · Verify <code>${pqVerifyAvg} ms/op</code> (<code>~${pqVerifyOpsSec} ops/s</code>, +1/1 tamper reject) vs Ed25519 <code>${edSignAvg}/${edVerifyAvg} ms/op</code> — ` +
      `proving why CAP-87 native host <code>env.crypto().ml_dsa_44_verify()</code> is essential on Protocol 30.</span>`;

    state.receipts.unshift({
      id: `bench-${Date.now()}`,
      timestamp: new Date().toISOString(),
      provenance: 'simulation',
      provenanceNote: 'Local 10x Browser Telemetry · Not Broadcast to Testnet',
      verdict: 'benchmark',
      title: `10x CAP-87 ML-DSA-44 vs Ed25519 Live Browser Benchmark (Agent #${agentId} · 160B Payload)`,
      durationMs: Math.round(wallMs),
      edSignAvg,
      edVerifyAvg,
      pqKeygenMs: pqKeygenFmt,
      pqSignAvg,
      pqVerifyAvg,
      pqVerifyOpsSec,
      rawTrace: {
        provenance: PROVENANCE_SIMULATION_LABEL,
        testnetBroadcast: false,
        benchmark: 'CAP-87 Live Browser Benchmark (10x ML-DSA-44 Sign + Verify vs Ed25519)',
        engine: '@noble/post-quantum@0.8.0 + @stellar/stellar-sdk@17.5.0 (100% local vendored)',
        iterations: BENCHMARK_ITERATIONS,
        payloadBytes: X402_PAYLOAD_BYTES,
        domainContext: MLDSA_CONTEXT_STRING,
        ephemeralMlDsa44PkSha256Prefix: pkFingerprint,
        comparison: {
          ed25519: {
            publicKeyBytes: ED25519_PUBLIC_KEY_BYTES,
            signatureBytes: ED25519_SIGNATURE_BYTES,
            quantumSecurity: 'Classical 128-bit (Shor-vulnerable)',
            signAvgMsPerOp: Number(edSignAvg),
            verifyAvgMsPerOp: Number(edVerifyAvg),
            signTotal10xMs: Math.round(edSignTotalMs * 100) / 100,
            verifyTotal10xMs: Math.round(edVerifyTotalMs * 100) / 100,
          },
          mlDsa44Fips204: {
            publicKeyBytes: MLDSA44_PUBLIC_KEY_BYTES,
            skBytes: MLDSA44_SK_BYTES,
            signatureBytes: MLDSA44_SIGNATURE_BYTES,
            sizeRatioVsEd25519: {
              publicKey: '41.0x (1312B / 32B)',
              signature: '37.81x (2420B / 64B)',
            },
            quantumSecurity: 'NIST FIPS 204 Level 2 (Module-LWE / Module-SIS)',
            sorobanHostFunction: 'env.crypto().ml_dsa_44_verify() (CAP-87)',
            keygenMs: Number(pqKeygenFmt),
            signAvgMsPerOp: Number(pqSignAvg),
            verifyAvgMsPerOp: Number(pqVerifyAvg),
            signRoundsMs: pqSignRoundsMs,
            verifyRoundsMs: pqVerifyRoundsMs,
            negativeTamperRejected: tamperRejected,
          },
        },
      },
    });
    renderReceipts();

    showToast(
      `CAP-87 10x Benchmark: ML-DSA-44 sign ${pqSignAvg} ms/op · verify ${pqVerifyAvg} ms/op (10/10 PASS)`,
      'ok',
    );
  } catch (err) {
    dom.benchStatusPill.classList.remove('is-done');
    dom.benchStatusPill.textContent = 'Benchmark Error';
    showToast(`Benchmark failed: ${err.message}`, 'err');
  } finally {
    state.busyBenchmark = false;
    dom.runBenchmarkBtn.disabled = false;
    dom.runBenchmarkBtnText.textContent =
      'CAP-87 Live Browser Benchmark (10x ML-DSA-44 Sign + Verify)';
  }
}

// ---------------------------------------------------------------------------
// Sync Orchestration & Boot
// ---------------------------------------------------------------------------

async function syncLiveTestnet({ resetSandbox = false, silent = false } = {}) {
  dom.syncLiveBtn.disabled = true;
  dom.syncIcon.classList.add('spin');
  dom.rpcBadge.classList.remove('mode-testnet', 'mode-error');
  dom.rpcBadge.classList.add('mode-loading');
  dom.rpcBadgeText.textContent = 'SYNCING TESTNET RPC...';

  try {
    const live = await fetchLiveTestnetState();
    state.live = live;
    if (!state.sandbox || resetSandbox) {
      seedSandboxFromLive(live);
    }
    renderLiveTelemetry();
    renderAgents();
    upsertLiveOnChainReceipt(live);
    if (!silent) {
      showToast(
        `Synced live Stellar Testnet Protocol ${live.protocolVersion} (Ledger #${Number(live.latestLedger).toLocaleString('en-US')})`,
        'ok',
      );
    }
  } catch (err) {
    dom.rpcBadge.classList.remove('mode-loading', 'mode-testnet');
    dom.rpcBadge.classList.add('mode-error');
    dom.rpcBadgeText.textContent = 'TESTNET RPC UNREACHABLE';
    dom.rpcTelemetryMeta.textContent = `Live RPC error: ${err.message}`;

    if (!state.sandbox) {
      seedSandboxFromLive(null);
      renderAgents();
    }
    if (!silent) {
      showToast(`Live Soroban RPC query failed: ${err.message}`, 'err');
    }
  } finally {
    dom.syncLiveBtn.disabled = false;
    dom.syncIcon.classList.remove('spin');
  }
}

async function boot() {
  try {
    const [depRes] = await Promise.all([
      fetch('./deployment.json', { headers: { Accept: 'application/json' } }).catch(() => null),
      loadDependencies(),
    ]);

    if (depRes && depRes.ok) {
      state.deployment = await depRes.json();
    }

    renderProofPanel();
    dom.muxedContractInput.value = getActiveContractId();
    updateMuxedEncoder();
    updateMuxedDecoder();

    // Generate real ephemeral browser ML-DSA-44 keys & sync live Soroban Testnet in parallel!
    await Promise.all([
      generateEphemeralSandboxKeys(),
      syncLiveTestnet({ resetSandbox: true, silent: true }),
    ]);

    renderAgents();
  } catch (err) {
    dom.rpcBadge.classList.remove('mode-loading');
    dom.rpcBadge.classList.add('mode-error');
    dom.rpcBadgeText.textContent = 'INITIALIZATION ERROR';
    showToast(`Failed to initialize BellGuard playground: ${err.message}`, 'err');
  }
}

// ---------------------------------------------------------------------------
// Event Listeners
// ---------------------------------------------------------------------------

dom.syncLiveBtn.addEventListener('click', () => {
  syncLiveTestnet({ resetSandbox: false, silent: false });
});

dom.copyContractBtn.addEventListener('click', () => {
  copyText(getActiveContractId(), 'Contract ID');
});

dom.targetAgentSelect.addEventListener('change', (e) => {
  state.selectedAgentId = Number(e.target.value);
  renderAgents();
});

dom.agentsContainer.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-action]');
  if (!btn) return;
  const action = btn.dataset.action;

  if (action === 'copy') {
    copyText(btn.dataset.copy, btn.dataset.label || 'Value');
  } else if (action === 'select-agent') {
    state.selectedAgentId = Number(btn.dataset.agentId);
    dom.targetAgentSelect.value = String(state.selectedAgentId);
    renderAgents();
  } else if (action === 'toggle-agent') {
    const id = Number(btn.dataset.agentId);
    const nextActive = btn.dataset.nextActive === 'true';
    toggleSandboxCircuitBreaker(id, nextActive);
  }
});

dom.scenarioButtons.forEach((btn) => {
  btn.addEventListener('click', () => {
    const scenario = btn.dataset.scenario;
    if (scenario) runSandboxScenario(scenario);
  });
});

dom.rotateKeysBtn.addEventListener('click', async () => {
  dom.rotateKeysBtn.disabled = true;
  try {
    const ms = await generateEphemeralSandboxKeys();
    renderAgents();
    showToast(`Generated fresh FIPS 204 ML-DSA-44 browser keypairs (${Math.round(ms)}ms)`, 'ok');
  } finally {
    dom.rotateKeysBtn.disabled = false;
  }
});

dom.resetSandboxBtn.addEventListener('click', () => {
  seedSandboxFromLive(state.live);
  renderAgents();
  resetPipeline();
  showToast('Sandbox balances, nonces, and circuit breakers reset to live Testnet state', 'ok');
});

dom.runBenchmarkBtn.addEventListener('click', () => {
  runCap87BrowserBenchmark();
});

dom.clearStreamBtn.addEventListener('click', () => {
  state.receipts = [];
  resetPipeline();
  renderReceipts();
});

// CAP-84 Muxed Explorer listeners
dom.muxedContractInput.addEventListener('input', updateMuxedEncoder);
dom.muxedAgentIdInput.addEventListener('input', updateMuxedEncoder);
dom.muxedDecodeInput.addEventListener('input', updateMuxedDecoder);

dom.presetChips.forEach((chip) => {
  chip.addEventListener('click', () => {
    dom.muxedAgentIdInput.value = chip.dataset.muxedPreset;
    updateMuxedEncoder();
  });
});

dom.copyMuxedBtn.addEventListener('click', () => {
  copyText(dom.muxedEncodedValue.textContent, 'CAP-84 W... address');
});

dom.sendToDecoderBtn.addEventListener('click', () => {
  dom.muxedDecodeInput.value = dom.muxedEncodedValue.textContent;
  updateMuxedDecoder();
  showToast('Loaded W... address into decoder', 'ok');
});

// Live Proof Panel, Audit Stream & RPC Verifier listeners
dom.receiptStream.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-verify-tx]');
  if (!btn) return;
  const hash = btn.dataset.verifyTx;
  dom.txHashInput.value = hash;
  verifyLiveTransaction(hash);
  dom.txVerifier?.scrollIntoView?.({ behavior: 'smooth', block: 'nearest' });
});

dom.proofTxTableBody.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-verify-tx]');
  if (!btn) return;
  const hash = btn.dataset.verifyTx;
  dom.txHashInput.value = hash;
  verifyLiveTransaction(hash);
});

dom.txVerifyForm.addEventListener('submit', (e) => {
  e.preventDefault();
  verifyLiveTransaction(dom.txHashInput.value);
});

boot();
