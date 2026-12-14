import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Address,
  Keypair,
  Networks,
  StrKey,
  encodeMuxedContractAddress,
  nativeToScVal,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import {
  LocalVaultSimulator,
  MLDSA44_PUBLIC_KEY_BYTES,
  MLDSA44_SECRET_KEY_BYTES,
  MLDSA44_SIGNATURE_BYTES,
  MLDSA_CONTEXT,
  MLDSA_CONTEXT_STRING,
  STROOPS_PER_XLM,
  X402_PAYLOAD_BYTES,
  buildX402SigningPayload,
  computeResourceHash,
  decodeAgentMuxedContract,
  encodeAgentMuxedContract,
  extractX402PayEvent,
  generatePqAgentKeys,
  getNativeXlmSacContractId,
  sha256,
  signX402Payment,
  verifyX402SignatureLocal,
} from '../src/sdk/bellguard.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

let passed = 0;
let failed = 0;

async function test(name, fn) {
  const start = performance.now();
  try {
    await fn();
    const ms = Math.round(performance.now() - start);
    passed += 1;
    console.log(`  [PASS] ${name} (${ms}ms)`);
  } catch (err) {
    failed += 1;
    console.error(`  [FAIL] ${name}`);
    console.error(`         ${err?.stack || err}`);
  }
}

console.log('\nBellGuard Protocol 30 Cryptographic & CAP-84/CAP-87 Unit Test Suite');
console.log('===================================================================');

const sampleContractId = getNativeXlmSacContractId(Networks.TESTNET);
const sampleMerchant = Keypair.fromRawEd25519Seed(
  sha256(Buffer.from('bellguard-test-merchant-v1')),
).publicKey();
const sampleResourceUrl = 'https://bellguard.local/api/x402/intel?topic=stellar-protocol-30';

await test('1. ML-DSA-44 keygen produces exact FIPS 204 sizes (1312B PK / 2560B SK)', () => {
  const keys = generatePqAgentKeys();
  assert.equal(keys.seed.length, 32);
  assert.equal(keys.publicKey.length, MLDSA44_PUBLIC_KEY_BYTES);
  assert.equal(keys.secretKey.length, MLDSA44_SECRET_KEY_BYTES);
  assert.equal(keys.publicKeyHex.length, MLDSA44_PUBLIC_KEY_BYTES * 2);
  assert.equal(keys.secretKeyHex.length, MLDSA44_SECRET_KEY_BYTES * 2);
});

await test('2. 160-byte domain-separated payload layout matches Agent 02 Soroban contract spec', () => {
  const agentId = 101n;
  const amountStroops = 5_000_000n; // 0.5 XLM
  const nonce = 7n;

  const payload = buildX402SigningPayload({
    networkPassphrase: Networks.TESTNET,
    contractId: sampleContractId,
    merchantAddress: sampleMerchant,
    agentId,
    amountStroops,
    nonce,
    resourceUrl: sampleResourceUrl,
  });

  assert.equal(payload.length, X402_PAYLOAD_BYTES);

  // [0..32] sha256(Networks.TESTNET)
  const expectedNetId = sha256(Buffer.from(Networks.TESTNET, 'utf8'));
  assert.deepEqual(payload.subarray(0, 32), expectedNetId);

  // [32..64] sha256(new Address(contractId).toScVal().toXDR())
  const contractXdr = Buffer.from(new Address(sampleContractId).toScVal().toXDR());
  assert.equal(contractXdr.length, 40);
  assert.equal(contractXdr.subarray(0, 8).toString('hex'), '0000001200000001');
  assert.deepEqual(payload.subarray(32, 64), sha256(contractXdr));

  // [64..96] sha256(new Address(merchantAddress).toScVal().toXDR())
  const merchantXdr = Buffer.from(new Address(sampleMerchant).toScVal().toXDR());
  assert.equal(merchantXdr.length, 44);
  assert.equal(merchantXdr.subarray(0, 12).toString('hex'), '000000120000000000000000');
  assert.deepEqual(payload.subarray(64, 96), sha256(merchantXdr));

  // [96..104] agentId (u64 BE)
  assert.equal(payload.readBigUInt64BE(96), agentId);

  // [104..120] amountStroops (i128 BE, high 64 bits 0n for positive < 2^64)
  assert.equal(payload.readBigUInt64BE(104), 0n);
  assert.equal(payload.readBigUInt64BE(112), amountStroops);

  // [120..128] nonce (u64 BE)
  assert.equal(payload.readBigUInt64BE(120), nonce);

  // [128..160] resourceHash (sha256(resourceUrl))
  assert.deepEqual(payload.subarray(128, 160), computeResourceHash(sampleResourceUrl));
});

await test('3. ML-DSA-44 sign & local verify succeed with context "bellguard-p30-v1"', () => {
  const keys = generatePqAgentKeys();
  const signed = signX402Payment({
    contractId: sampleContractId,
    merchantAddress: sampleMerchant,
    agentId: 101n,
    amountStroops: 10_000_000n,
    nonce: 0n,
    resourceUrl: sampleResourceUrl,
    pqSecretKey: keys.secretKey,
  });

  assert.equal(signed.payload.length, 160);
  assert.equal(signed.signature.length, MLDSA44_SIGNATURE_BYTES);
  assert.equal(signed.contextString, MLDSA_CONTEXT_STRING);

  const ok = verifyX402SignatureLocal({
    payload: signed.payload,
    signature: signed.signature,
    pqPublicKey: keys.publicKey,
  });
  assert.equal(ok, true);

  const wrongCtx = verifyX402SignatureLocal({
    payload: signed.payload,
    signature: signed.signature,
    pqPublicKey: keys.publicKey,
    context: new TextEncoder().encode('bellguard-wrong-v0'),
  });
  assert.equal(wrongCtx, false);

  const otherKeys = generatePqAgentKeys();
  const wrongPk = verifyX402SignatureLocal({
    payload: signed.payload,
    signature: signed.signature,
    pqPublicKey: otherKeys.publicKey,
  });
  assert.equal(wrongPk, false);
});

await test('4. 1-byte signature tamper & 1-byte payload tamper are strictly rejected', () => {
  const keys = generatePqAgentKeys();
  const signed = signX402Payment({
    contractId: sampleContractId,
    merchantAddress: sampleMerchant,
    agentId: 102n,
    amountStroops: 2_500_000n,
    nonce: 3n,
    resourceUrl: sampleResourceUrl,
    pqSecretKey: keys.secretKey,
  });

  // Tamper signature at start, middle, end
  for (const idx of [0, 1210, MLDSA44_SIGNATURE_BYTES - 1]) {
    const tamperedSig = Buffer.from(signed.signature);
    tamperedSig[idx] ^= 0x01;
    assert.equal(
      verifyX402SignatureLocal({
        payload: signed.payload,
        signature: tamperedSig,
        pqPublicKey: keys.publicKey,
      }),
      false,
      `Tampered signature byte ${idx} must fail verification`,
    );
  }

  // Tamper payload across every domain-separation segment
  for (const idx of [0, 32, 64, 103, 119, 127, 159]) {
    const tamperedPayload = Buffer.from(signed.payload);
    tamperedPayload[idx] ^= 0x01;
    assert.equal(
      verifyX402SignatureLocal({
        payload: tamperedPayload,
        signature: signed.signature,
        pqPublicKey: keys.publicKey,
      }),
      false,
      `Tampered payload byte ${idx} must fail verification`,
    );
  }
});

await test('5. CAP-84 W... muxed contract encoding/decoding & ScVal roundtrip', () => {
  const testIds = [0n, 101n, 102n, 999_999n, 18446744073709551615n];
  for (const id of testIds) {
    const muxW = encodeAgentMuxedContract(sampleContractId, id);
    assert.equal(muxW.startsWith('W'), true);
    assert.equal(muxW.length, 69);
    assert.equal(StrKey.isValidMuxedContract(muxW), true);

    // Cross-check against @stellar/stellar-sdk top-level helper
    assert.equal(muxW, encodeMuxedContractAddress(sampleContractId, id.toString()));

    const decoded = decodeAgentMuxedContract(muxW);
    assert.equal(decoded.contractId, sampleContractId);
    assert.equal(decoded.agentId, id);

    // Verify Soroban ScVal XDR roundtrip
    const scVal = new Address(muxW).toScVal();
    assert.equal(scVal.toXDR().length, 48);
    assert.equal(Address.fromScVal(scVal).toString(), muxW);
    assert.equal(scValToNative(scVal), muxW);
  }
});

await test('6. Cross-verify Agent 02 deterministic test vector (contracts/bellguard/test_vector.json)', () => {
  const vectorPath = path.join(ROOT_DIR, 'contracts', 'bellguard', 'test_vector.json');
  assert.equal(fs.existsSync(vectorPath), true, `Missing ${vectorPath}`);
  const vec = JSON.parse(fs.readFileSync(vectorPath, 'utf8'));

  assert.equal(vec.context_utf8, MLDSA_CONTEXT_STRING);
  assert.equal(vec.msg_len, X402_PAYLOAD_BYTES);

  const keys = generatePqAgentKeys(vec.seed_hex);
  assert.equal(keys.publicKeyHex, vec.public_key_hex);
  assert.equal(keys.secretKeyHex, vec.secret_key_hex);
  assert.equal(sha256(keys.publicKey).toString('hex'), vec.public_key_sha256);

  const msg = Buffer.from(vec.msg_hex, 'hex');
  const sig = Buffer.from(vec.signature_hex, 'hex');
  const ctx = Buffer.from(vec.context_hex, 'hex');
  assert.deepEqual(ctx, Buffer.from(MLDSA_CONTEXT));

  // Verify vector signature
  assert.equal(
    verifyX402SignatureLocal({ payload: msg, signature: sig, pqPublicKey: keys.publicKey, context: ctx }),
    true,
  );

  // Re-generate deterministic FIPS 204 signature and verify bit-for-bit equality
  const regenSig = Buffer.from(
    ml_dsa44.sign(msg, keys.secretKey, { context: ctx, extraEntropy: false }),
  );
  assert.equal(regenSig.toString('hex'), vec.signature_hex);
  assert.equal(sha256(regenSig).toString('hex'), vec.signature_sha256);
});

await test('7. LocalVaultSimulator enforces policy limits, replay nonce, merchant whitelist, circuit breaker & CAP-87', () => {
  const sim = new LocalVaultSimulator();
  const keys101 = sim.getAgentKeys(101);
  const mux101 = encodeAgentMuxedContract(sim.contractId, 101n);
  const resHash = computeResourceHash(sampleResourceUrl);

  // 7a. Valid payment (0.5 XLM <= 2 XLM per-tx limit)
  const validSig = signX402Payment({
    contractId: sim.contractId,
    merchantAddress: sim.merchantAddress,
    agentId: 101n,
    amountStroops: 5_000_000n,
    nonce: 0n,
    resourceHash: resHash,
    pqSecretKey: keys101.secretKey,
  });
  const receipt = sim.payX402({
    agentMuxed: mux101,
    merchantAddress: sim.merchantAddress,
    amountStroops: 5_000_000n,
    nonce: 0n,
    resourceHash: resHash,
    pqSignature: validSig.signature,
  });
  assert.equal(receipt.ok, true);
  assert.equal(receipt.mode, 'local-sim');
  assert.equal(receipt.txCount, 1);

  // 7b. Replay with old nonce=0 -> InvalidNonce (#9)
  assert.throws(
    () =>
      sim.payX402({
        agentMuxed: mux101,
        merchantAddress: sim.merchantAddress,
        amountStroops: 5_000_000n,
        nonce: 0n,
        resourceHash: resHash,
        pqSignature: validSig.signature,
      }),
    (err) => err.errorCode === 9 && err.errorName === 'InvalidNonce',
  );

  // 7c. Over per-tx limit (5 XLM > 2 XLM) -> ExceedsPerTxLimit (#6)
  const overSig = signX402Payment({
    contractId: sim.contractId,
    merchantAddress: sim.merchantAddress,
    agentId: 101n,
    amountStroops: 5n * STROOPS_PER_XLM,
    nonce: 1n,
    resourceHash: resHash,
    pqSecretKey: keys101.secretKey,
  });
  assert.throws(
    () =>
      sim.payX402({
        agentMuxed: mux101,
        merchantAddress: sim.merchantAddress,
        amountStroops: 5n * STROOPS_PER_XLM,
        nonce: 1n,
        resourceHash: resHash,
        pqSignature: overSig.signature,
      }),
    (err) => err.errorCode === 6 && err.errorName === 'ExceedsPerTxLimit',
  );

  // 7d. Rogue merchant -> MerchantNotAllowed (#5)
  const rogueSig = signX402Payment({
    contractId: sim.contractId,
    merchantAddress: sim.rogueMerchantAddress,
    agentId: 101n,
    amountStroops: 5_000_000n,
    nonce: 1n,
    resourceHash: resHash,
    pqSecretKey: keys101.secretKey,
  });
  assert.throws(
    () =>
      sim.payX402({
        agentMuxed: mux101,
        merchantAddress: sim.rogueMerchantAddress,
        amountStroops: 5_000_000n,
        nonce: 1n,
        resourceHash: resHash,
        pqSignature: rogueSig.signature,
      }),
    (err) => err.errorCode === 5 && err.errorName === 'MerchantNotAllowed',
  );

  // 7e. Tampered 1-byte ML-DSA-44 signature -> CAP87_ML_DSA_VERIFY_PANIC
  const goodNextSig = signX402Payment({
    contractId: sim.contractId,
    merchantAddress: sim.merchantAddress,
    agentId: 101n,
    amountStroops: 5_000_000n,
    nonce: 1n,
    resourceHash: resHash,
    pqSecretKey: keys101.secretKey,
  });
  const badSig = Buffer.from(goodNextSig.signature);
  badSig[42] ^= 0xff;
  assert.throws(
    () =>
      sim.payX402({
        agentMuxed: mux101,
        merchantAddress: sim.merchantAddress,
        amountStroops: 5_000_000n,
        nonce: 1n,
        resourceHash: resHash,
        pqSignature: badSig,
      }),
    (err) => err.errorCode === 'CAP87_ML_DSA_VERIFY_PANIC',
  );

  // 7f. Circuit breaker pause -> AgentPaused (#4)
  sim.setAgentActive(101, false);
  assert.throws(
    () =>
      sim.payX402({
        agentMuxed: mux101,
        merchantAddress: sim.merchantAddress,
        amountStroops: 5_000_000n,
        nonce: 1n,
        resourceHash: resHash,
        pqSignature: goodNextSig.signature,
      }),
    (err) => err.errorCode === 4 && err.errorName === 'AgentPaused',
  );
});

await test('8. Soroban v30 #[contractevent] X402PaymentSettled XDR event roundtrip & extraction', () => {
  const resHash = computeResourceHash(sampleResourceUrl);
  const rawCid = StrKey.decodeContract(sampleContractId);
  const ev = new xdr.ContractEvent({
    ext: xdr.ExtensionPoint.v0(),
    contractId: new xdr.ContractId(rawCid),
    type: xdr.ContractEventType.contract,
    body: xdr.ContractEventBody.v0(
      new xdr.ContractEventV0({
        topics: [
          nativeToScVal('x402_pay', { type: 'symbol' }),
          nativeToScVal(101n, { type: 'u64' }),
          new Address(sampleMerchant).toScVal(),
        ],
        data: nativeToScVal(
          {
            amount: 5_000_000n,
            nonce: 3n,
            resource_hash: resHash,
            tx_count: 9n,
          },
          {
            type: {
              amount: ['symbol', 'i128'],
              nonce: ['symbol', 'u64'],
              resource_hash: ['symbol', 'bytes'],
              tx_count: ['symbol', 'u64'],
            },
          },
        ),
      }),
    ),
  });

  const roundtripped = xdr.ContractEvent.fromXDR(ev.toXDR());
  const parsed = extractX402PayEvent(roundtripped, sampleContractId);
  assert.ok(parsed, 'extractX402PayEvent must decode X402PaymentSettled');
  assert.equal(parsed.contractId, sampleContractId);
  assert.equal(parsed.agentId, 101);
  assert.equal(parsed.merchantAddress, sampleMerchant);
  assert.equal(parsed.amountStroops, '5000000');
  assert.equal(parsed.nonce, 3);
  assert.equal(parsed.resourceHash, resHash.toString('hex'));
  assert.equal(parsed.txCount, 9);
});

console.log('-------------------------------------------------------------------');
console.log(`Summary: ${passed} passed, ${failed} failed\n`);
if (failed > 0) process.exit(1);
