import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  Account,
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
} from '@stellar/stellar-sdk';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';

export const TESTNET_RPC_URL = 'https://soroban-testnet.stellar.org';
export const TESTNET_HORIZON_URL = 'https://horizon-testnet.stellar.org';
export const FRIENDBOT_URL = 'https://friendbot.stellar.org';
export const STELLAR_EXPERT_TESTNET_BASE = 'https://stellar.expert/explorer/testnet';

export const MLDSA_CONTEXT_STRING = 'bellguard-p30-v1';
export const MLDSA_CONTEXT = new TextEncoder().encode(MLDSA_CONTEXT_STRING);
export const MLDSA44_PUBLIC_KEY_BYTES = 1312;
export const MLDSA44_SECRET_KEY_BYTES = 2560;
export const MLDSA44_SIGNATURE_BYTES = 2420;
export const X402_PAYLOAD_BYTES = 160;
export const STROOPS_PER_XLM = 10_000_000n;
export const SECONDS_PER_DAY = 86_400n;

export const BELLGUARD_ERRORS = Object.freeze({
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

export class BellGuardError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'BellGuardError';
    Object.assign(this, details);
  }
}

export function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

export function toUint8Array(input, expectedLength, label = 'bytes') {
  let bytes;
  if (input instanceof Uint8Array) {
    bytes = input;
  } else if (typeof input === 'string') {
    const cleaned = input.startsWith('0x') ? input.slice(2) : input;
    bytes = Buffer.from(cleaned, 'hex');
  } else if (Array.isArray(input)) {
    bytes = Uint8Array.from(input);
  } else {
    throw new TypeError(`Invalid ${label}: expected Uint8Array, Buffer, or hex string`);
  }
  if (expectedLength !== undefined && bytes.length !== expectedLength) {
    throw new RangeError(`Invalid ${label} length: expected ${expectedLength}, got ${bytes.length}`);
  }
  return bytes;
}

export function formatXlm(stroops) {
  const value = BigInt(stroops);
  const negative = value < 0n;
  const abs = negative ? -value : value;
  const whole = abs / STROOPS_PER_XLM;
  const frac = (abs % STROOPS_PER_XLM).toString().padStart(7, '0').replace(/0+$/, '');
  return `${negative ? '-' : ''}${whole}${frac ? `.${frac}` : ''}`;
}

export function getNativeXlmSacContractId(networkPassphrase = Networks.TESTNET) {
  return Asset.native().contractId(networkPassphrase);
}

export function explorerTxUrl(txHash) {
  return txHash ? `${STELLAR_EXPERT_TESTNET_BASE}/tx/${txHash}` : null;
}

export function explorerContractUrl(contractId) {
  return contractId && StrKey.isValidContract(contractId)
    ? `${STELLAR_EXPERT_TESTNET_BASE}/contract/${contractId}`
    : null;
}

/**
 * Parse a simple .env file into key/value pairs without external packages.
 */
export function parseEnvFile(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return {};
  const text = fs.readFileSync(filePath, 'utf8');
  const parsed = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    let val = line.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    parsed[key] = val;
  }
  return parsed;
}

/**
 * Load runtime configuration from process.env > .env.local > .env > deployment.json.
 * Never leaks secrets into deployment.json; strictly switches mode based on BELLGUARD_CONTRACT_ID.
 */
export function loadRuntimeConfig(rootDir = process.cwd()) {
  const dotEnv = parseEnvFile(path.join(rootDir, '.env'));
  const dotEnvLocal = parseEnvFile(path.join(rootDir, '.env.local'));
  const merged = { ...dotEnv, ...dotEnvLocal };
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined && v !== '') merged[k] = v;
  }

  let deployment = null;
  const deploymentPath = path.join(rootDir, 'deployment.json');
  if (fs.existsSync(deploymentPath)) {
    try {
      deployment = JSON.parse(fs.readFileSync(deploymentPath, 'utf8'));
    } catch {
      deployment = null;
    }
  }

  const envContractId = merged.BELLGUARD_CONTRACT_ID || '';
  const deploymentContractId = deployment?.contractId || '';
  const contractId = StrKey.isValidContract(envContractId)
    ? envContractId
    : StrKey.isValidContract(deploymentContractId)
      ? deploymentContractId
      : '';

  const relayerSecret = merged.RELAYER_SECRET || merged.ADMIN_SECRET || '';
  const adminSecret = merged.ADMIN_SECRET || merged.RELAYER_SECRET || '';
  const rpcUrl = merged.STELLAR_RPC_URL || merged.SOROBAN_RPC_URL || TESTNET_RPC_URL;
  const networkPassphrase = merged.STELLAR_NETWORK_PASSPHRASE || Networks.TESTNET;
  const merchantAddress =
    merged.MERCHANT_ADDRESS ||
    deployment?.merchantAddress ||
    '';

  const mode = contractId ? 'testnet-live' : 'local-sim';

  return {
    mode,
    contractId,
    rpcUrl,
    networkPassphrase,
    relayerSecret,
    adminSecret,
    merchantAddress,
    agent101PqSecretHex: merged.AGENT_101_PQ_SECRET_HEX || '',
    agent101PqSeedHex: merged.AGENT_101_PQ_SEED_HEX || '',
    agent102PqSecretHex: merged.AGENT_102_PQ_SECRET_HEX || '',
    agent102PqSeedHex: merged.AGENT_102_PQ_SEED_HEX || '',
    port: Number(merged.PORT || 3000),
    deployment,
    env: merged,
  };
}

/**
 * Parse Soroban RPC simulation / execution errors into structured BellGuard error info.
 */
export function parseSorobanError(rawErr) {
  const text =
    typeof rawErr === 'string'
      ? rawErr
      : rawErr?.message || JSON.stringify(rawErr ?? '');

  const contractMatch = text.match(/Error\(Contract,\s*#(\d+)\)/i);
  if (contractMatch) {
    const code = Number(contractMatch[1]);
    const info = BELLGUARD_ERRORS[code] || {
      code,
      name: `ContractError_${code}`,
      message: `Contract rejected transaction with error #${code}`,
    };
    return {
      errorCode: info.code,
      errorName: info.name,
      errorDetail: info.message,
      category: 'contract-policy',
      rawError: text,
    };
  }

  if (
    /Error\(Crypto/i.test(text) ||
    /ml_dsa_44_verify/i.test(text) ||
    /InvalidInput/i.test(text) ||
    /InvalidAction/i.test(text) ||
    /HostError.*Crypto/i.test(text) ||
    /CAP-87/i.test(text)
  ) {
    return {
      errorCode: 'CAP87_ML_DSA_VERIFY_PANIC',
      errorName: 'MlDsa44VerificationFailed',
      errorDetail: 'CAP-87 native host ml_dsa_44_verify panicked on invalid post-quantum signature',
      category: 'cap87-crypto',
      rawError: text,
    };
  }

  return {
    errorCode: 'SOROBAN_EXECUTION_ERROR',
    errorName: 'SorobanExecutionError',
    errorDetail: text.slice(0, 320),
    category: 'rpc',
    rawError: text,
  };
}

/**
 * 1. Generate NIST FIPS 204 ML-DSA-44 keypair (1312B PK / 2560B SK).
 */
export function generatePqAgentKeys(seedInput) {
  const seed =
    seedInput !== undefined
      ? toUint8Array(seedInput, 32, 'ML-DSA-44 seed')
      : crypto.randomBytes(32);
  const { publicKey, secretKey } = ml_dsa44.keygen(seed);
  if (
    publicKey.length !== MLDSA44_PUBLIC_KEY_BYTES ||
    secretKey.length !== MLDSA44_SECRET_KEY_BYTES
  ) {
    throw new Error(
      `Unexpected ML-DSA-44 key lengths: pk=${publicKey.length}, sk=${secretKey.length}`,
    );
  }
  return {
    seed: Buffer.from(seed),
    publicKey: Buffer.from(publicKey),
    secretKey: Buffer.from(secretKey),
    seedHex: Buffer.from(seed).toString('hex'),
    publicKeyHex: Buffer.from(publicKey).toString('hex'),
    secretKeyHex: Buffer.from(secretKey).toString('hex'),
  };
}

/**
 * 2. Encode CAP-84 W... muxed contract address from Contract ID (C...) + u64 agentId.
 */
export function encodeAgentMuxedContract(contractId, agentId) {
  if (!StrKey.isValidContract(contractId)) {
    throw new TypeError(`Invalid Stellar contract ID: ${contractId}`);
  }
  const idBig = BigInt(agentId);
  if (idBig < 0n || idBig > 0xffffffffffffffffn) {
    throw new RangeError(`agentId out of u64 range: ${agentId}`);
  }
  const rawContract = Buffer.from(StrKey.decodeContract(contractId));
  const idBuf = Buffer.alloc(8);
  idBuf.writeBigUInt64BE(idBig, 0);
  return StrKey.encodeMuxedContract(Buffer.concat([rawContract, idBuf]));
}

/**
 * Decode CAP-84 W... muxed contract address back into { contractId, agentId }.
 */
export function decodeAgentMuxedContract(muxedAddress) {
  if (!StrKey.isValidMuxedContract(muxedAddress)) {
    throw new TypeError(`Invalid CAP-84 muxed contract address: ${muxedAddress}`);
  }
  const raw = Buffer.from(StrKey.decodeMuxedContract(muxedAddress));
  if (raw.length !== 40) {
    throw new RangeError(`Unexpected decoded muxed contract length: ${raw.length}`);
  }
  return {
    contractId: StrKey.encodeContract(raw.subarray(0, 32)),
    agentId: raw.readBigUInt64BE(32),
    muxedAddress,
  };
}

/**
 * Hash a resource URL into a 32-byte resourceHash (or pass through an existing 32-byte hash).
 */
export function computeResourceHash(resourceUrlOrHash) {
  if (resourceUrlOrHash instanceof Uint8Array) {
    if (resourceUrlOrHash.length !== 32) {
      throw new RangeError(`resourceHash must be 32 bytes, got ${resourceUrlOrHash.length}`);
    }
    return Buffer.from(resourceUrlOrHash);
  }
  if (typeof resourceUrlOrHash !== 'string' || resourceUrlOrHash.length === 0) {
    throw new TypeError('resourceUrl must be a non-empty string or 32-byte Uint8Array');
  }
  return sha256(Buffer.from(resourceUrlOrHash, 'utf8'));
}

/**
 * Write a signed 128-bit integer in big-endian two's complement (16 bytes).
 * For positive values < 2^64, high 64 bits are 0n.
 */
function writeInt128BE(buf, value, offset) {
  const big = BigInt(value);
  const MIN_I128 = -(1n << 127n);
  const MAX_I128 = (1n << 127n) - 1n;
  if (big < MIN_I128 || big > MAX_I128) {
    throw new RangeError(`i128 value out of range: ${value}`);
  }
  const unsigned = big < 0n ? (1n << 128n) + big : big;
  const hi = unsigned >> 64n;
  const lo = unsigned & 0xffffffffffffffffn;
  buf.writeBigUInt64BE(hi, offset);
  buf.writeBigUInt64BE(lo, offset + 8);
}

/**
 * 3. Build Agent 02's exact 160-byte domain-separated ML-DSA-44 payload:
 *   [0..32]   sha256(networkPassphrase)                              == env.ledger().network_id()
 *   [32..64]  sha256(new Address(contractId).toScVal().toXDR())      == sha256(current_contract_address.to_xdr())
 *   [64..96]  sha256(new Address(merchantAddress).toScVal().toXDR()) == sha256(merchant.to_xdr())
 *   [96..104] agentId (u64 BE)
 *   [104..120] amountStroops (i128 BE, high 64 bits 0n for positive < 2^64)
 *   [120..128] nonce (u64 BE)
 *   [128..160] resourceHash (sha256(resourceUrl), 32 bytes)
 */
export function buildX402SigningPayload({
  networkPassphrase = Networks.TESTNET,
  contractId,
  merchantAddress,
  agentId,
  amountStroops,
  nonce,
  resourceUrl,
  resourceHash,
}) {
  if (!StrKey.isValidContract(contractId)) {
    throw new TypeError(`Invalid contractId for signing payload: ${contractId}`);
  }
  if (!merchantAddress) {
    throw new TypeError('merchantAddress is required for signing payload');
  }

  const networkId = sha256(Buffer.from(networkPassphrase, 'utf8'));
  const contractXdrHash = sha256(new Address(contractId).toScVal().toXDR());
  const merchantXdrHash = sha256(new Address(merchantAddress).toScVal().toXDR());
  const resolvedResourceHash =
    resourceHash !== undefined
      ? toUint8Array(resourceHash, 32, 'resourceHash')
      : computeResourceHash(resourceUrl);

  const payload = Buffer.alloc(X402_PAYLOAD_BYTES);
  networkId.copy(payload, 0);
  contractXdrHash.copy(payload, 32);
  merchantXdrHash.copy(payload, 64);
  payload.writeBigUInt64BE(BigInt(agentId), 96);
  writeInt128BE(payload, BigInt(amountStroops), 104);
  payload.writeBigUInt64BE(BigInt(nonce), 120);
  Buffer.from(resolvedResourceHash).copy(payload, 128);

  return payload;
}

/**
 * 4. Build 160-byte payload and sign with pure FIPS 204 ML-DSA-44 using context "bellguard-p30-v1".
 */
export function signX402Payment({
  networkPassphrase = Networks.TESTNET,
  contractId,
  merchantAddress,
  agentId,
  amountStroops,
  nonce,
  resourceUrl,
  resourceHash,
  pqSecretKey,
  context = MLDSA_CONTEXT,
}) {
  const secretKeyBytes = toUint8Array(pqSecretKey, MLDSA44_SECRET_KEY_BYTES, 'ML-DSA-44 secretKey');
  const resolvedResourceHash =
    resourceHash !== undefined
      ? Buffer.from(toUint8Array(resourceHash, 32, 'resourceHash'))
      : computeResourceHash(resourceUrl);

  const payload = buildX402SigningPayload({
    networkPassphrase,
    contractId,
    merchantAddress,
    agentId,
    amountStroops,
    nonce,
    resourceHash: resolvedResourceHash,
  });

  const signature = Buffer.from(ml_dsa44.sign(payload, secretKeyBytes, { context }));
  if (signature.length !== MLDSA44_SIGNATURE_BYTES) {
    throw new Error(`Unexpected ML-DSA-44 signature length: ${signature.length}`);
  }

  return {
    payload,
    payloadHex: payload.toString('hex'),
    resourceHash: resolvedResourceHash,
    resourceHashHex: resolvedResourceHash.toString('hex'),
    signature,
    signatureHex: signature.toString('hex'),
    context: Buffer.from(context),
    contextString: Buffer.from(context).toString('utf8'),
    muxedAddress: encodeAgentMuxedContract(contractId, agentId),
  };
}

/**
 * 5. Local pure-JS FIPS 204 ML-DSA-44 verification (mirrors Soroban CAP-87 host verify).
 */
export function verifyX402SignatureLocal({
  payload,
  signature,
  pqPublicKey,
  context = MLDSA_CONTEXT,
  networkPassphrase = Networks.TESTNET,
  contractId,
  merchantAddress,
  agentId,
  amountStroops,
  nonce,
  resourceUrl,
  resourceHash,
}) {
  try {
    const pkBytes = toUint8Array(pqPublicKey, MLDSA44_PUBLIC_KEY_BYTES, 'ML-DSA-44 publicKey');
    const sigBytes = toUint8Array(signature, MLDSA44_SIGNATURE_BYTES, 'ML-DSA-44 signature');
    const msgBytes =
      payload !== undefined
        ? toUint8Array(payload, X402_PAYLOAD_BYTES, 'x402 payload')
        : buildX402SigningPayload({
            networkPassphrase,
            contractId,
            merchantAddress,
            agentId,
            amountStroops,
            nonce,
            resourceUrl,
            resourceHash,
          });
    return Boolean(ml_dsa44.verify(sigBytes, msgBytes, pkBytes, { context }));
  } catch {
    return false;
  }
}

/**
 * Deterministic Offline Simulator used ONLY when BELLGUARD_CONTRACT_ID is unset.
 * Mirrors contracts/bellguard/src/lib.rs rule-for-rule and executes REAL ML-DSA-44 verification.
 */
export class LocalVaultSimulator {
  constructor(options = {}) {
    this.mode = 'local-sim';
    this.networkPassphrase = options.networkPassphrase || Networks.TESTNET;
    // Deterministic valid StrKey contract ID for offline CAP-84 W... & 160-byte payload generation
    const simContractHash = sha256(Buffer.from('bellguard-local-sim-vault-v1', 'utf8'));
    this.contractId = options.contractId || StrKey.encodeContract(simContractHash);
    this.paymentToken = getNativeXlmSacContractId(this.networkPassphrase);

    const adminKp = Keypair.fromRawEd25519Seed(sha256(Buffer.from('bellguard-local-sim-admin-v1')));
    const merchantKp = Keypair.fromRawEd25519Seed(sha256(Buffer.from('bellguard-local-sim-merchant-v1')));
    const rogueKp = Keypair.fromRawEd25519Seed(sha256(Buffer.from('bellguard-local-sim-rogue-v1')));

    this.adminAddress = options.adminAddress || adminKp.publicKey();
    this.merchantAddress = options.merchantAddress || merchantKp.publicKey();
    this.rogueMerchantAddress = options.rogueMerchantAddress || rogueKp.publicKey();

    this.vaultBalance = BigInt(options.initialBalanceStroops ?? 200n * STROOPS_PER_XLM);
    this.totalSettled = 0n;
    this.txCount = 0n;
    this.receipts = new Map();
    this.agents = new Map();
    this.agentKeys = new Map();

    const seed101 = sha256(Buffer.from('bellguard-local-sim-agent-101-mldsa44'));
    const seed102 = sha256(Buffer.from('bellguard-local-sim-agent-102-mldsa44'));
    const keys101 = generatePqAgentKeys(seed101);
    const keys102 = generatePqAgentKeys(seed102);

    this.registerAgentInternal({
      agentId: 101,
      name: 'Research Bot',
      keys: keys101,
      perTxLimit: 2n * STROOPS_PER_XLM,
      dailyLimit: 10n * STROOPS_PER_XLM,
      allowedMerchants: [this.merchantAddress],
    });

    this.registerAgentInternal({
      agentId: 102,
      name: 'Data Fetcher',
      keys: keys102,
      perTxLimit: 1n * STROOPS_PER_XLM,
      dailyLimit: 5n * STROOPS_PER_XLM,
      allowedMerchants: [this.merchantAddress],
    });
  }

  registerAgentInternal({ agentId, name, keys, perTxLimit, dailyLimit, allowedMerchants }) {
    const id = Number(agentId);
    const nowDay = BigInt(Math.floor(Date.now() / 1000)) / SECONDS_PER_DAY;
    this.agentKeys.set(id, keys);
    this.agents.set(id, {
      agentId: id,
      name,
      muxedAddress: encodeAgentMuxedContract(this.contractId, BigInt(id)),
      pqPublicKey: keys.publicKey,
      perTxLimit: BigInt(perTxLimit),
      dailyLimit: BigInt(dailyLimit),
      spentToday: 0n,
      dayBucket: nowDay,
      nonce: 0n,
      active: true,
      allowedMerchants: [...allowedMerchants],
    });
  }

  getAgentKeys(agentId) {
    return this.agentKeys.get(Number(agentId)) || null;
  }

  setAgentActive(agentId, active) {
    const agent = this.agents.get(Number(agentId));
    if (!agent) {
      throw new BellGuardError(BELLGUARD_ERRORS[3].message, {
        mode: 'local-sim',
        errorCode: 3,
        errorName: 'AgentNotFound',
        errorDetail: BELLGUARD_ERRORS[3].message,
      });
    }
    agent.active = Boolean(active);
    const simHash = sha256(
      Buffer.from(`sim:toggle:${agent.agentId}:${agent.active}:${Date.now()}:${Math.random()}`),
    ).toString('hex');
    return {
      ok: true,
      mode: 'local-sim',
      simulated: true,
      txHash: simHash,
      ledger: null,
      contractId: this.contractId,
      agentId: agent.agentId,
      active: agent.active,
      muxedAddress: agent.muxedAddress,
      explorerUrl: null,
    };
  }

  payX402({ agentMuxed, merchantAddress, amountStroops, nonce, resourceHash, pqSignature }) {
    const amount = BigInt(amountStroops);
    const nonceBig = BigInt(nonce);
    const resHash = Buffer.from(toUint8Array(resourceHash, 32, 'resourceHash'));
    const sigBytes = Buffer.from(toUint8Array(pqSignature, MLDSA44_SIGNATURE_BYTES, 'pqSignature'));

    const fail = (code, extra = {}) => {
      const info = BELLGUARD_ERRORS[code];
      throw new BellGuardError(info.message, {
        mode: 'local-sim',
        simulated: true,
        errorCode: info.code,
        errorName: info.name,
        errorDetail: info.message,
        category: 'contract-policy',
        ...extra,
      });
    };

    if (amount <= 0n) fail(8);

    let decoded;
    try {
      decoded = decodeAgentMuxedContract(agentMuxed);
    } catch {
      fail(10);
    }
    if (decoded.contractId !== this.contractId) fail(11);

    const agentId = Number(decoded.agentId);
    const policy = this.agents.get(agentId);
    if (!policy) fail(3);
    if (!policy.active) fail(4);
    if (nonceBig !== policy.nonce) fail(9);
    if (amount > policy.perTxLimit) fail(6);
    if (!policy.allowedMerchants.includes(merchantAddress)) fail(5);

    const currentDay = BigInt(Math.floor(Date.now() / 1000)) / SECONDS_PER_DAY;
    if (currentDay > policy.dayBucket) {
      policy.dayBucket = currentDay;
      policy.spentToday = 0n;
    }
    const newSpent = policy.spentToday + amount;
    if (newSpent > policy.dailyLimit) fail(7);

    const payload = buildX402SigningPayload({
      networkPassphrase: this.networkPassphrase,
      contractId: this.contractId,
      merchantAddress,
      agentId,
      amountStroops: amount,
      nonce: nonceBig,
      resourceHash: resHash,
    });

    const sigValid = verifyX402SignatureLocal({
      payload,
      signature: sigBytes,
      pqPublicKey: policy.pqPublicKey,
      context: MLDSA_CONTEXT,
    });
    if (!sigValid) {
      throw new BellGuardError(
        'CAP-87 native host ml_dsa_44_verify panicked on invalid post-quantum signature',
        {
          mode: 'local-sim',
          simulated: true,
          errorCode: 'CAP87_ML_DSA_VERIFY_PANIC',
          errorName: 'MlDsa44VerificationFailed',
          errorDetail: 'CAP-87 native host ml_dsa_44_verify panicked on invalid post-quantum signature',
          category: 'cap87-crypto',
          muxedAddress: agentMuxed,
          payloadHex: payload.toString('hex'),
          signatureLength: sigBytes.length,
        },
      );
    }

    if (this.vaultBalance < amount) {
      fail(13);
    }

    policy.spentToday = newSpent;
    policy.nonce = nonceBig + 1n;
    this.vaultBalance -= amount;
    this.totalSettled += amount;
    this.txCount += 1n;

    const txHash = sha256(
      Buffer.concat([payload, sigBytes.subarray(0, 64), Buffer.from(String(this.txCount))]),
    ).toString('hex');

    const receipt = {
      ok: true,
      mode: 'local-sim',
      simulated: true,
      txHash,
      ledger: null,
      txCount: Number(this.txCount),
      contractId: this.contractId,
      agentId,
      muxedAddress: agentMuxed,
      merchantAddress,
      amountStroops: amount.toString(),
      amountXlm: formatXlm(amount),
      nonce: Number(nonceBig),
      resourceHash: resHash.toString('hex'),
      payloadBytes: X402_PAYLOAD_BYTES,
      signatureBytes: sigBytes.length,
      explorerUrl: null,
      timestamp: new Date().toISOString(),
    };
    this.receipts.set(txHash, receipt);
    return receipt;
  }

  getReceipt(txHash) {
    return this.receipts.get(txHash) || null;
  }

  getState() {
    const agents = Array.from(this.agents.values()).map((a) => ({
      agentId: a.agentId,
      agent_id: a.agentId,
      name: a.name,
      muxedAddress: a.muxedAddress,
      pqPubkeyLength: a.pqPublicKey.length,
      pqPubkeyFingerprint: sha256(a.pqPublicKey).toString('hex').slice(0, 16),
      perTxLimitStroops: a.perTxLimit.toString(),
      perTxLimitXlm: formatXlm(a.perTxLimit),
      dailyLimitStroops: a.dailyLimit.toString(),
      dailyLimitXlm: formatXlm(a.dailyLimit),
      spentTodayStroops: a.spentToday.toString(),
      spentTodayXlm: formatXlm(a.spentToday),
      remainingDailyStroops: (a.dailyLimit - a.spentToday).toString(),
      remainingDailyXlm: formatXlm(a.dailyLimit - a.spentToday),
      dayBucket: Number(a.dayBucket),
      nonce: Number(a.nonce),
      active: a.active,
      allowedMerchants: [...a.allowedMerchants],
    }));

    return {
      mode: 'local-sim',
      simulated: true,
      network: 'Stellar Testnet (Local Deterministic Simulator)',
      networkPassphrase: this.networkPassphrase,
      protocolVersion: 30,
      latestLedger: null,
      contractId: this.contractId,
      paymentToken: this.paymentToken,
      merchantAddress: this.merchantAddress,
      rogueMerchantAddress: this.rogueMerchantAddress,
      explorerContractUrl: null,
      contractExplorerUrl: null,
      vaultBalanceStroops: this.vaultBalance.toString(),
      vaultBalanceXlm: formatXlm(this.vaultBalance),
      totalSettledStroops: this.totalSettled.toString(),
      totalSettledXlm: formatXlm(this.totalSettled),
      txCount: Number(this.txCount),
      cryptoSpec: '1312B PK · 2420B Sig · 160B Payload',
      cryptoDetails: {
        algorithm: 'ML-DSA-44 (NIST FIPS 204 / CAP-87)',
        context: MLDSA_CONTEXT_STRING,
        publicKeyBytes: MLDSA44_PUBLIC_KEY_BYTES,
        signatureBytes: MLDSA44_SIGNATURE_BYTES,
        payloadBytes: X402_PAYLOAD_BYTES,
      },
      agents,
    };
  }
}

/**
 * Helper: execute a read-only Soroban contract call via simulateTransaction (no funded account needed).
 */
export async function simulateReadOnlyContractCall({
  contractId,
  method,
  args = [],
  rpcUrl = TESTNET_RPC_URL,
  networkPassphrase = Networks.TESTNET,
}) {
  const server = new rpc.Server(rpcUrl);
  const dummyAccount = new Account(Keypair.random().publicKey(), '0');
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(dummyAccount, {
    fee: '100',
    networkPassphrase,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    const parsed = parseSorobanError(sim.error);
    throw new BellGuardError(parsed.errorDetail, {
      mode: 'testnet-live',
      stage: 'simulation',
      ...parsed,
    });
  }
  if (!sim.result?.retval) {
    return null;
  }
  return scValToNative(sim.result.retval);
}

/**
 * Helper: submit a state-changing Soroban contract call and poll until SUCCESS or FAILED.
 */
export async function invokeContractOnTestnet({
  contractId,
  signerSecret,
  method,
  args = [],
  rpcUrl = TESTNET_RPC_URL,
  networkPassphrase = Networks.TESTNET,
  fee = '100000',
  timeoutSeconds = 60,
  pollAttempts = 30,
  pollIntervalMs = 1500,
}) {
  if (!signerSecret) {
    throw new BellGuardError('Missing signer secret key (RELAYER_SECRET / ADMIN_SECRET)', {
      mode: 'testnet-live',
      errorCode: 'MISSING_SIGNER_SECRET',
      errorName: 'MissingSignerSecret',
    });
  }
  const server = new rpc.Server(rpcUrl);
  const signer = Keypair.fromSecret(signerSecret);
  const account = await server.getAccount(signer.publicKey());
  const contract = new Contract(contractId);

  const tx = new TransactionBuilder(account, {
    fee,
    networkPassphrase,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(timeoutSeconds)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    const parsed = parseSorobanError(sim.error);
    throw new BellGuardError(parsed.errorDetail, {
      mode: 'testnet-live',
      stage: 'simulation',
      ...parsed,
    });
  }

  const prepared = rpc.assembleTransaction(tx, sim).build();
  prepared.sign(signer);
  const sent = await server.sendTransaction(prepared);

  if (sent.status === 'ERROR') {
    const parsed = parseSorobanError(sent.errorResult || sent.errorResultXdr || sent);
    throw new BellGuardError(parsed.errorDetail, {
      mode: 'testnet-live',
      stage: 'send',
      txHash: sent.hash,
      ...parsed,
    });
  }

  for (let i = 0; i < pollAttempts; i++) {
    const res = await server.getTransaction(sent.hash);
    if (res.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      const returnValue = res.returnValue ? scValToNative(res.returnValue) : null;
      return {
        txHash: sent.hash,
        ledger: res.ledger,
        createdAt: res.createdAt,
        returnValue,
        explorerUrl: explorerTxUrl(sent.hash),
      };
    }
    if (res.status === rpc.Api.GetTransactionStatus.FAILED) {
      const parsed = parseSorobanError(res.resultXdr || `Transaction failed on-chain: ${sent.hash}`);
      throw new BellGuardError(parsed.errorDetail, {
        mode: 'testnet-live',
        stage: 'execution',
        txHash: sent.hash,
        explorerUrl: explorerTxUrl(sent.hash),
        ...parsed,
      });
    }
    await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
  }

  throw new BellGuardError(`Transaction confirmation timed out: ${sent.hash}`, {
    mode: 'testnet-live',
    stage: 'poll-timeout',
    txHash: sent.hash,
    explorerUrl: explorerTxUrl(sent.hash),
  });
}

/**
 * 6. Settle an x402 payment via BellGuardVault::pay_x402 on live Stellar Testnet
 *    (or offline LocalVaultSimulator ONLY when contractId is unset).
 */
export async function settleX402OnTestnet({
  contractId,
  relayerSecret,
  agentId,
  merchantAddress,
  amountStroops,
  nonce,
  resourceUrl,
  resourceHash,
  pqSecretKey,
  pqSignature,
  rpcUrl = TESTNET_RPC_URL,
  networkPassphrase = Networks.TESTNET,
  localSimStore = null,
}) {
  const resolvedResourceHash =
    resourceHash !== undefined
      ? Buffer.from(toUint8Array(resourceHash, 32, 'resourceHash'))
      : computeResourceHash(resourceUrl);

  // Offline Simulation Fallback Mode ONLY when BELLGUARD_CONTRACT_ID is unset
  if (!contractId) {
    const sim = localSimStore || new LocalVaultSimulator({ networkPassphrase });
    const simContractId = sim.contractId;
    const muxedW = encodeAgentMuxedContract(simContractId, BigInt(agentId));

    let sigBytes;
    if (pqSignature !== undefined) {
      sigBytes = Buffer.from(toUint8Array(pqSignature, MLDSA44_SIGNATURE_BYTES, 'pqSignature'));
    } else {
      const keyObj = pqSecretKey
        ? { secretKey: pqSecretKey }
        : sim.getAgentKeys(agentId);
      if (!keyObj?.secretKey) {
        throw new BellGuardError(`Missing ML-DSA-44 secret key for Agent #${agentId}`, {
          mode: 'local-sim',
          errorCode: 'MISSING_PQ_KEY',
        });
      }
      const signed = signX402Payment({
        networkPassphrase,
        contractId: simContractId,
        merchantAddress,
        agentId,
        amountStroops,
        nonce,
        resourceHash: resolvedResourceHash,
        pqSecretKey: keyObj.secretKey,
      });
      sigBytes = signed.signature;
    }

    return sim.payX402({
      agentMuxed: muxedW,
      merchantAddress,
      amountStroops,
      nonce,
      resourceHash: resolvedResourceHash,
      pqSignature: sigBytes,
    });
  }

  // 100% REAL Stellar Testnet Protocol 30 Soroban RPC settlement
  const muxedW = encodeAgentMuxedContract(contractId, BigInt(agentId));
  let sigBytes;
  let payload;
  if (pqSignature !== undefined) {
    sigBytes = Buffer.from(toUint8Array(pqSignature, MLDSA44_SIGNATURE_BYTES, 'pqSignature'));
    payload = buildX402SigningPayload({
      networkPassphrase,
      contractId,
      merchantAddress,
      agentId,
      amountStroops,
      nonce,
      resourceHash: resolvedResourceHash,
    });
  } else {
    const signed = signX402Payment({
      networkPassphrase,
      contractId,
      merchantAddress,
      agentId,
      amountStroops,
      nonce,
      resourceHash: resolvedResourceHash,
      pqSecretKey,
    });
    sigBytes = signed.signature;
    payload = signed.payload;
  }

  try {
    const result = await invokeContractOnTestnet({
      contractId,
      signerSecret: relayerSecret,
      method: 'pay_x402',
      args: [
        new Address(muxedW).toScVal(),
        new Address(merchantAddress).toScVal(),
        nativeToScVal(BigInt(amountStroops), { type: 'i128' }),
        nativeToScVal(BigInt(nonce), { type: 'u64' }),
        nativeToScVal(resolvedResourceHash, { type: 'bytes' }),
        nativeToScVal(sigBytes, { type: 'bytes' }),
      ],
      rpcUrl,
      networkPassphrase,
    });

    return {
      ok: true,
      mode: 'testnet-live',
      simulated: false,
      txHash: result.txHash,
      ledger: result.ledger,
      txCount: result.returnValue !== null ? Number(result.returnValue) : null,
      contractId,
      agentId: Number(agentId),
      muxedAddress: muxedW,
      merchantAddress,
      amountStroops: BigInt(amountStroops).toString(),
      amountXlm: formatXlm(amountStroops),
      nonce: Number(nonce),
      resourceHash: resolvedResourceHash.toString('hex'),
      payloadBytes: payload.length,
      signatureBytes: sigBytes.length,
      explorerUrl: result.explorerUrl,
      timestamp: new Date().toISOString(),
    };
  } catch (err) {
    if (err instanceof BellGuardError) {
      err.muxedAddress = err.muxedAddress || muxedW;
      err.contractId = contractId;
      err.agentId = Number(agentId);
      err.merchantAddress = merchantAddress;
      err.amountStroops = BigInt(amountStroops).toString();
      err.nonce = Number(nonce);
      err.resourceHash = resolvedResourceHash.toString('hex');
      err.payloadBytes = payload.length;
      err.signatureBytes = sigBytes.length;
      throw err;
    }
    const parsed = parseSorobanError(err);
    throw new BellGuardError(parsed.errorDetail, {
      mode: 'testnet-live',
      simulated: false,
      contractId,
      agentId: Number(agentId),
      muxedAddress: muxedW,
      merchantAddress,
      amountStroops: BigInt(amountStroops).toString(),
      nonce: Number(nonce),
      resourceHash: resolvedResourceHash.toString('hex'),
      payloadBytes: payload.length,
      signatureBytes: sigBytes.length,
      ...parsed,
    });
  }
}

/**
 * 7. Fetch live vault telemetry, balance, and agent policies from Stellar Testnet RPC
 *    (or LocalVaultSimulator ONLY when contractId is unset).
 */
export async function fetchVaultState({
  contractId,
  rpcUrl = TESTNET_RPC_URL,
  networkPassphrase = Networks.TESTNET,
  agentIds = [101, 102],
  agentNames = { 101: 'Research Bot', 102: 'Data Fetcher' },
  merchantAddress = '',
  localSimStore = null,
} = {}) {
  if (!contractId) {
    const sim = localSimStore || new LocalVaultSimulator({ networkPassphrase });
    return sim.getState();
  }

  const server = new rpc.Server(rpcUrl);
  const [versionInfo, health, statsRaw, sacBalRes] = await Promise.all([
    server.getVersionInfo().catch(() => null),
    server.getHealth().catch(() => null),
    simulateReadOnlyContractCall({
      contractId,
      method: 'get_stats',
      args: [],
      rpcUrl,
      networkPassphrase,
    }),
    server.getSACBalance(contractId, Asset.native()).catch(() => null),
  ]);

  let vaultBalanceStroops = 0n;
  if (sacBalRes?.balanceEntry?.amount !== undefined) {
    vaultBalanceStroops = BigInt(sacBalRes.balanceEntry.amount);
  } else {
    try {
      const bal = await simulateReadOnlyContractCall({
        contractId,
        method: 'get_vault_balance',
        args: [],
        rpcUrl,
        networkPassphrase,
      });
      vaultBalanceStroops = BigInt(bal ?? 0n);
    } catch {
      try {
        const xlmSac = getNativeXlmSacContractId(networkPassphrase);
        const bal = await simulateReadOnlyContractCall({
          contractId: xlmSac,
          method: 'balance',
          args: [new Address(contractId).toScVal()],
          rpcUrl,
          networkPassphrase,
        });
        vaultBalanceStroops = BigInt(bal ?? 0n);
      } catch {
        vaultBalanceStroops = 0n;
      }
    }
  }

  const totalSettledStroops = Array.isArray(statsRaw) ? BigInt(statsRaw[0] ?? 0n) : 0n;
  const txCount = Array.isArray(statsRaw) ? Number(statsRaw[1] ?? 0n) : 0;

  const agents = [];
  for (const rawId of agentIds) {
    const id = Number(rawId);
    const policy = await simulateReadOnlyContractCall({
      contractId,
      method: 'get_agent',
      args: [nativeToScVal(BigInt(id), { type: 'u64' })],
      rpcUrl,
      networkPassphrase,
    }).catch(() => null);

    if (!policy) continue;

    const pkBytes = policy.pq_pubkey ? Buffer.from(policy.pq_pubkey) : Buffer.alloc(0);
    const perTx = BigInt(policy.per_tx_limit ?? 0n);
    const daily = BigInt(policy.daily_limit ?? 0n);
    const spent = BigInt(policy.spent_today ?? 0n);
    const remaining = daily > spent ? daily - spent : 0n;
    const allowedMerchants = Array.isArray(policy.allowed_merchants)
      ? policy.allowed_merchants.map((m) => String(m))
      : [];

    agents.push({
      agentId: Number(policy.agent_id ?? id),
      agent_id: Number(policy.agent_id ?? id),
      name: agentNames[id] || `Agent #${id}`,
      muxedAddress: encodeAgentMuxedContract(contractId, BigInt(id)),
      pqPubkeyLength: pkBytes.length,
      pqPubkeyFingerprint: pkBytes.length ? sha256(pkBytes).toString('hex').slice(0, 16) : '',
      perTxLimitStroops: perTx.toString(),
      perTxLimitXlm: formatXlm(perTx),
      dailyLimitStroops: daily.toString(),
      dailyLimitXlm: formatXlm(daily),
      spentTodayStroops: spent.toString(),
      spentTodayXlm: formatXlm(spent),
      remainingDailyStroops: remaining.toString(),
      remainingDailyXlm: formatXlm(remaining),
      dayBucket: Number(policy.day_bucket ?? 0n),
      nonce: Number(policy.nonce ?? 0n),
      active: Boolean(policy.active),
      allowedMerchants,
    });
  }

  const inferredMerchant =
    merchantAddress || agents[0]?.allowedMerchants?.[0] || '';

  return {
    mode: 'testnet-live',
    simulated: false,
    network: 'Stellar Testnet (Protocol 30)',
    networkPassphrase,
    protocolVersion: versionInfo?.protocolVersion ?? 30,
    rpcVersion: versionInfo?.version ?? null,
    latestLedger: health?.latestLedger ?? null,
    contractId,
    paymentToken: getNativeXlmSacContractId(networkPassphrase),
    merchantAddress: inferredMerchant,
    explorerContractUrl: explorerContractUrl(contractId),
    contractExplorerUrl: explorerContractUrl(contractId),
    vaultBalanceStroops: vaultBalanceStroops.toString(),
    vaultBalanceXlm: formatXlm(vaultBalanceStroops),
    totalSettledStroops: totalSettledStroops.toString(),
    totalSettledXlm: formatXlm(totalSettledStroops),
    txCount,
    cryptoSpec: '1312B PK · 2420B Sig · 160B Payload',
    cryptoDetails: {
      algorithm: 'ML-DSA-44 (NIST FIPS 204 / CAP-87)',
      context: MLDSA_CONTEXT_STRING,
      publicKeyBytes: MLDSA44_PUBLIC_KEY_BYTES,
      signatureBytes: MLDSA44_SIGNATURE_BYTES,
      payloadBytes: X402_PAYLOAD_BYTES,
    },
    agents,
  };
}

/**
 * 8. Toggle emergency circuit-breaker active status for a CAP-84 sub-agent on Testnet
 *    (or LocalVaultSimulator ONLY when contractId is unset).
 */
export async function setAgentActiveOnTestnet({
  contractId,
  adminSecret,
  agentId,
  active,
  rpcUrl = TESTNET_RPC_URL,
  networkPassphrase = Networks.TESTNET,
  localSimStore = null,
}) {
  if (!contractId) {
    const sim = localSimStore || new LocalVaultSimulator({ networkPassphrase });
    return sim.setAgentActive(agentId, active);
  }

  const result = await invokeContractOnTestnet({
    contractId,
    signerSecret: adminSecret,
    method: 'set_agent_active',
    args: [
      nativeToScVal(BigInt(agentId), { type: 'u64' }),
      nativeToScVal(Boolean(active), { type: 'bool' }),
    ],
    rpcUrl,
    networkPassphrase,
  });

  return {
    ok: true,
    mode: 'testnet-live',
    simulated: false,
    txHash: result.txHash,
    ledger: result.ledger,
    contractId,
    agentId: Number(agentId),
    active: Boolean(active),
    muxedAddress: encodeAgentMuxedContract(contractId, BigInt(agentId)),
    explorerUrl: result.explorerUrl,
  };
}

/**
 * Extract a decoded BellGuard `x402_pay` (`X402PaymentSettled`) event from a Stellar SDK v17.5 ContractEvent.
 */
export function extractX402PayEvent(ev, expectedContractId = '') {
  if (!ev) return null;
  const rawCid =
    typeof ev.contractId === 'function'
      ? ev.contractId()
      : ev.contractId?.value ?? ev.contractId;
  if (!rawCid) return null;
  const evContractId = StrKey.encodeContract(Buffer.from(rawCid));
  if (expectedContractId && evContractId !== expectedContractId) return null;

  const body = typeof ev.body === 'function' ? ev.body() : ev.body;
  const v0 = typeof body?.v0 === 'function' ? body.v0() : body?.v0 ?? body?.value;
  if (!v0) return null;

  const rawTopics = typeof v0.topics === 'function' ? v0.topics() : v0.topics || [];
  const rawData = typeof v0.data === 'function' ? v0.data() : v0.data;
  const topics = rawTopics.map((t) => scValToNative(t));
  if (topics[0] !== 'x402_pay') return null;

  const data = rawData ? scValToNative(rawData) : null;
  const agentId = Number(topics[1]);
  const merchantAddress = String(topics[2]);

  let amount = 0n;
  let nonce = 0;
  let resourceHash = '';
  let txCount = null;

  if (Array.isArray(data)) {
    amount = BigInt(data[0] ?? 0n);
    nonce = Number(data[1] ?? 0);
    resourceHash = data[2] ? Buffer.from(data[2]).toString('hex') : '';
    txCount = data[3] !== undefined ? Number(data[3]) : null;
  } else if (data && typeof data === 'object') {
    amount = BigInt(data.amount ?? 0n);
    nonce = Number(data.nonce ?? 0);
    const rh = data.resource_hash ?? data.resourceHash;
    resourceHash = rh ? Buffer.from(rh).toString('hex') : '';
    const tc = data.tx_count ?? data.txCount;
    txCount = tc !== undefined ? Number(tc) : null;
  }

  return {
    contractId: evContractId,
    agentId,
    merchantAddress,
    amountStroops: amount.toString(),
    amountXlm: formatXlm(amount),
    nonce,
    resourceHash,
    txCount,
  };
}

/**
 * Verify an x402 payment transaction hash on live Stellar Testnet RPC (or local-sim receipt store).
 * Checks that the transaction succeeded and emitted BellGuardVault's `x402_pay` event matching
 * the requested contract, merchant, amount, and resourceHash.
 */
export async function verifyX402PaymentReceipt({
  txHash,
  contractId,
  expectedMerchant,
  expectedAmountStroops,
  expectedResourceHash,
  rpcUrl = TESTNET_RPC_URL,
  localSimStore = null,
}) {
  if (!txHash || typeof txHash !== 'string' || !/^[0-9a-fA-F]{64}$/.test(txHash.trim())) {
    return { valid: false, reason: 'Invalid transaction hash format (expected 64-char hex)' };
  }
  const cleanHash = txHash.trim().toLowerCase();

  if (!contractId) {
    const sim = localSimStore;
    const receipt = sim?.getReceipt(cleanHash);
    if (!receipt) {
      return { valid: false, mode: 'local-sim', reason: 'Transaction receipt not found in local simulator' };
    }
    if (expectedMerchant && receipt.merchantAddress !== expectedMerchant) {
      return { valid: false, mode: 'local-sim', reason: 'Merchant mismatch on x402 receipt' };
    }
    if (
      expectedAmountStroops !== undefined &&
      BigInt(receipt.amountStroops) < BigInt(expectedAmountStroops)
    ) {
      return { valid: false, mode: 'local-sim', reason: 'Settled amount below x402 invoice price' };
    }
    if (expectedResourceHash && receipt.resourceHash !== expectedResourceHash) {
      return { valid: false, mode: 'local-sim', reason: 'Resource hash mismatch on x402 receipt' };
    }
    return { valid: true, mode: 'local-sim', receipt };
  }

  const server = new rpc.Server(rpcUrl);
  const txRes = await server.getTransaction(cleanHash);
  if (txRes.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    return {
      valid: false,
      mode: 'testnet-live',
      reason: `Transaction status on Stellar Testnet is ${txRes.status}`,
    };
  }

  // Inspect contract events emitted by this transaction for `X402PaymentSettled` (`x402_pay`)
  let matchedEvent = null;
  const events = txRes.events?.contractEventsXdr || [];
  for (const txEventList of events) {
    const list = Array.isArray(txEventList) ? txEventList : [txEventList];
    for (const ev of list) {
      try {
        const parsed = extractX402PayEvent(ev, contractId);
        if (!parsed) continue;
        if (expectedMerchant && parsed.merchantAddress !== expectedMerchant) continue;
        if (
          expectedAmountStroops !== undefined &&
          BigInt(parsed.amountStroops) < BigInt(expectedAmountStroops)
        ) {
          continue;
        }
        if (expectedResourceHash && parsed.resourceHash !== expectedResourceHash) continue;
        matchedEvent = parsed;
        break;
      } catch {
        // Ignore non-matching diagnostic/system events
      }
    }
    if (matchedEvent) break;
  }

  if (!matchedEvent) {
    return {
      valid: false,
      mode: 'testnet-live',
      reason: 'Confirmed tx does not contain a matching BellGuard x402_pay event for this resource/merchant/amount',
    };
  }

  return {
    valid: true,
    mode: 'testnet-live',
    receipt: {
      txHash: cleanHash,
      ledger: txRes.ledger,
      explorerUrl: explorerTxUrl(cleanHash),
      ...matchedEvent,
    },
  };
}
