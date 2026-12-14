import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  Address,
  Keypair,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
} from '@stellar/stellar-sdk';
import {
  FRIENDBOT_URL,
  STROOPS_PER_XLM,
  TESTNET_RPC_URL,
  encodeAgentMuxedContract,
  explorerContractUrl,
  explorerTxUrl,
  formatXlm,
  generatePqAgentKeys,
  getNativeXlmSacContractId,
  invokeContractOnTestnet,
  parseEnvFile,
  parseSorobanError,
  sha256,
} from '../src/sdk/bellguard.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

function parseCliArgs(argv) {
  const args = {
    wasmPath: '',
    useCli: false,
    depositXlm: 200n,
    rpcUrl: process.env.STELLAR_RPC_URL || TESTNET_RPC_URL,
  };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--wasm' && argv[i + 1]) {
      args.wasmPath = path.resolve(argv[++i]);
    } else if (token === '--use-cli') {
      args.useCli = true;
    } else if (token === '--deposit-xlm' && argv[i + 1]) {
      args.depositXlm = BigInt(argv[++i]);
    } else if (token === '--rpc-url' && argv[i + 1]) {
      args.rpcUrl = argv[++i];
    }
  }
  return args;
}

function resolveWasmPath(explicitPath) {
  const candidates = [
    explicitPath,
    path.join(ROOT_DIR, 'artifacts', 'bellguard.wasm'),
    path.join(ROOT_DIR, 'contracts', 'bellguard', 'target', 'wasm32v1-none', 'release', 'bellguard.wasm'),
    path.join(ROOT_DIR, 'contracts', 'bellguard', 'target', 'wasm32-unknown-unknown', 'release', 'bellguard.wasm'),
  ].filter(Boolean);

  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return null;
}

async function fundViaFriendbot(publicKey, label) {
  const url = `${FRIENDBOT_URL}/?addr=${encodeURIComponent(publicKey)}`;
  const res = await fetch(url);
  if (res.ok) {
    const body = await res.json().catch(() => ({}));
    console.log(`  [Friendbot] Funded ${label} (${publicKey}) -> tx=${body.hash || 'ok'}`);
    return { funded: true, alreadyFunded: false, txHash: body.hash || null };
  }
  const text = await res.text().catch(() => '');
  if (res.status === 400 && /createAccountAlreadyExist|already/i.test(text)) {
    console.log(`  [Friendbot] ${label} (${publicKey}) is already funded on Testnet.`);
    return { funded: true, alreadyFunded: true, txHash: null };
  }
  throw new Error(`Friendbot failed for ${label} (${publicKey}): HTTP ${res.status} ${text.slice(0, 200)}`);
}

async function submitSorobanOperation({ server, signer, operation, networkPassphrase }) {
  const account = await server.getAccount(signer.publicKey());
  const tx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase,
  })
    .addOperation(operation)
    .setTimeout(60)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    const parsed = parseSorobanError(sim.error);
    throw new Error(`Soroban simulation failed: ${parsed.errorName} — ${parsed.errorDetail}`);
  }

  const prepared = rpc.assembleTransaction(tx, sim).build();
  prepared.sign(signer);
  const sent = await server.sendTransaction(prepared);

  if (sent.status === 'ERROR') {
    throw new Error(`Soroban sendTransaction ERROR: ${JSON.stringify(sent.errorResult || sent)}`);
  }

  for (let i = 0; i < 30; i++) {
    const res = await server.getTransaction(sent.hash);
    if (res.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      return {
        txHash: sent.hash,
        ledger: res.ledger,
        returnValue: res.returnValue ? scValToNative(res.returnValue) : null,
        explorerUrl: explorerTxUrl(sent.hash),
      };
    }
    if (res.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Soroban tx FAILED on-chain: ${sent.hash}`);
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Soroban tx confirmation timeout: ${sent.hash}`);
}

function deployViaStellarCli({ wasmPath, adminSecret }) {
  const stellarBin = path.join(ROOT_DIR, 'bin', process.platform === 'win32' ? 'stellar.exe' : 'stellar');
  if (!fs.existsSync(stellarBin)) {
    throw new Error(`Stellar CLI binary not found at ${stellarBin}`);
  }
  const stdout = execFileSync(
    stellarBin,
    [
      'contract',
      'deploy',
      '--wasm',
      wasmPath,
      '--source-account',
      adminSecret,
      '--network',
      'testnet',
    ],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  );
  const lines = stdout.trim().split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const contractId = lines[lines.length - 1];
  if (!StrKey.isValidContract(contractId)) {
    throw new Error(`Unexpected contract ID from stellar CLI: ${stdout}`);
  }
  return contractId;
}

function writeEnvLocal(envPath, kv) {
  const lines = [
    '# BellGuard Local Secrets & Testnet Deployment Config (GITIGNORED — DO NOT COMMIT)',
    `# Generated at ${new Date().toISOString()}`,
    '',
    ...Object.entries(kv).map(([k, v]) => `${k}=${v}`),
    '',
  ];
  fs.writeFileSync(envPath, lines.join('\n'), { encoding: 'utf8', mode: 0o600 });
}

async function main() {
  const cli = parseCliArgs(process.argv.slice(2));
  const networkPassphrase = Networks.TESTNET;
  const server = new rpc.Server(cli.rpcUrl);

  console.log('\nBellGuard — Stellar Testnet Protocol 30 ("Bell") Deployer');
  console.log('=========================================================');

  const wasmPath = resolveWasmPath(cli.wasmPath);
  if (!wasmPath) {
    console.error('\n[ERROR] Compiled Soroban contract WASM not found.');
    console.error('Expected one of:');
    console.error('  - artifacts/bellguard.wasm');
    console.error('  - contracts/bellguard/target/wasm32v1-none/release/bellguard.wasm');
    console.error('\nHow to build or obtain bellguard.wasm:');
    console.error('  1) Push to GitHub to run .github/workflows/build-soroban.yml and download `bellguard-wasm` artifact into ./artifacts/bellguard.wasm');
    console.error('  2) Or if Rust + wasm32v1-none are installed locally: cd contracts/bellguard && ..\\..\\bin\\stellar.exe contract build');
    console.error('  3) Or specify an explicit path: node scripts/deploy-testnet.mjs --wasm <path/to/bellguard.wasm>\n');
    process.exit(1);
  }

  const wasmBytes = fs.readFileSync(wasmPath);
  const wasmSha256 = sha256(wasmBytes).toString('hex');
  console.log(`  WASM: ${path.relative(ROOT_DIR, wasmPath)} (${wasmBytes.length} bytes, sha256=${wasmSha256.slice(0, 16)}...)`);

  const versionInfo = await server.getVersionInfo();
  const health = await server.getHealth();
  console.log(
    `  RPC : ${cli.rpcUrl} (protocolVersion=${versionInfo.protocolVersion}, latestLedger=${health.latestLedger})`,
  );

  // Reuse existing local secrets if present, otherwise generate fresh Testnet keypairs
  const existingEnv = parseEnvFile(path.join(ROOT_DIR, '.env.local'));
  const adminKp = existingEnv.ADMIN_SECRET
    ? Keypair.fromSecret(existingEnv.ADMIN_SECRET)
    : Keypair.random();
  const merchantKp = existingEnv.MERCHANT_SECRET
    ? Keypair.fromSecret(existingEnv.MERCHANT_SECRET)
    : Keypair.random();
  const rogueKp = existingEnv.ROGUE_MERCHANT_SECRET
    ? Keypair.fromSecret(existingEnv.ROGUE_MERCHANT_SECRET)
    : Keypair.random();

  console.log('\n[1/6] Funding Testnet accounts via Friendbot...');
  await fundViaFriendbot(adminKp.publicKey(), 'Admin/Relayer');
  await fundViaFriendbot(merchantKp.publicKey(), 'Whitelisted Merchant');
  await fundViaFriendbot(rogueKp.publicKey(), 'Rogue Merchant (Test Target)');

  console.log('\n[2/6] Generating NIST FIPS 204 ML-DSA-44 keypairs for CAP-84 sub-agents...');
  const keys101 = existingEnv.AGENT_101_PQ_SEED_HEX
    ? generatePqAgentKeys(existingEnv.AGENT_101_PQ_SEED_HEX)
    : generatePqAgentKeys();
  const keys102 = existingEnv.AGENT_102_PQ_SEED_HEX
    ? generatePqAgentKeys(existingEnv.AGENT_102_PQ_SEED_HEX)
    : generatePqAgentKeys();
  console.log(`  Agent #101 (Research Bot) ML-DSA-44 PK: 1312B (sha256=${sha256(keys101.publicKey).toString('hex').slice(0, 16)}...)`);
  console.log(`  Agent #102 (Data Fetcher) ML-DSA-44 PK: 1312B (sha256=${sha256(keys102.publicKey).toString('hex').slice(0, 16)}...)`);

  console.log('\n[3/6] Deploying BellGuard Soroban v30 contract to Stellar Testnet...');
  let contractId = '';
  let uploadTx = null;
  let deployTx = null;

  if (cli.useCli) {
    contractId = deployViaStellarCli({ wasmPath, adminSecret: adminKp.secret() });
    console.log(`  [CLI] Deployed Contract ID: ${contractId}`);
  } else {
    uploadTx = await submitSorobanOperation({
      server,
      signer: adminKp,
      operation: Operation.uploadContractWasm({ wasm: wasmBytes }),
      networkPassphrase,
    });
    const uploadedWasmHash = Buffer.from(uploadTx.returnValue || Buffer.from(wasmSha256, 'hex'));
    console.log(`  Uploaded WASM -> tx=${uploadTx.txHash} (ledger #${uploadTx.ledger})`);

    const salt = crypto.randomBytes(32);
    deployTx = await submitSorobanOperation({
      server,
      signer: adminKp,
      operation: Operation.createCustomContract({
        address: new Address(adminKp.publicKey()),
        wasmHash: uploadedWasmHash,
        salt,
      }),
      networkPassphrase,
    });
    contractId = String(deployTx.returnValue);
    if (!StrKey.isValidContract(contractId)) {
      throw new Error(`Contract deploy returned invalid contract ID: ${contractId}`);
    }
    console.log(`  Deployed Contract -> ${contractId} (tx=${deployTx.txHash}, ledger #${deployTx.ledger})`);
  }

  const xlmSac = getNativeXlmSacContractId(networkPassphrase);
  const mux101 = encodeAgentMuxedContract(contractId, 101n);
  const mux102 = encodeAgentMuxedContract(contractId, 102n);

  console.log('\n[4/6] Invoking init(admin, native XLM SAC)...');
  const initTx = await invokeContractOnTestnet({
    contractId,
    signerSecret: adminKp.secret(),
    method: 'init',
    args: [
      new Address(adminKp.publicKey()).toScVal(),
      new Address(xlmSac).toScVal(),
    ],
    rpcUrl: cli.rpcUrl,
    networkPassphrase,
  });
  console.log(`  init -> tx=${initTx.txHash} (ledger #${initTx.ledger})`);

  const depositStroops = cli.depositXlm * STROOPS_PER_XLM;
  console.log(`\n[5/6] Depositing ${cli.depositXlm} XLM into shared vault via CAP-84 W... address...`);
  const depositTx = await invokeContractOnTestnet({
    contractId,
    signerSecret: adminKp.secret(),
    method: 'deposit',
    args: [
      new Address(adminKp.publicKey()).toScVal(),
      new Address(mux101).toScVal(),
      nativeToScVal(depositStroops, { type: 'i128' }),
    ],
    rpcUrl: cli.rpcUrl,
    networkPassphrase,
  });
  console.log(`  deposit (${cli.depositXlm} XLM) -> tx=${depositTx.txHash} (ledger #${depositTx.ledger})`);

  console.log('\n[6/6] Registering CAP-84 AI sub-agents with ML-DSA-44 public keys & spend policies...');
  const allowedMerchantsScVal = nativeToScVal([new Address(merchantKp.publicKey())], { type: 'vec' });

  const perTx101 = 2n * STROOPS_PER_XLM;
  const daily101 = 10n * STROOPS_PER_XLM;
  const reg101Tx = await invokeContractOnTestnet({
    contractId,
    signerSecret: adminKp.secret(),
    method: 'register_agent',
    args: [
      nativeToScVal(101n, { type: 'u64' }),
      nativeToScVal(keys101.publicKey, { type: 'bytes' }),
      nativeToScVal(perTx101, { type: 'i128' }),
      nativeToScVal(daily101, { type: 'i128' }),
      allowedMerchantsScVal,
    ],
    rpcUrl: cli.rpcUrl,
    networkPassphrase,
  });
  console.log(`  register_agent #101 (Research Bot, 2 XLM/tx, 10 XLM/day) -> tx=${reg101Tx.txHash}`);

  const perTx102 = 1n * STROOPS_PER_XLM;
  const daily102 = 5n * STROOPS_PER_XLM;
  const reg102Tx = await invokeContractOnTestnet({
    contractId,
    signerSecret: adminKp.secret(),
    method: 'register_agent',
    args: [
      nativeToScVal(102n, { type: 'u64' }),
      nativeToScVal(keys102.publicKey, { type: 'bytes' }),
      nativeToScVal(perTx102, { type: 'i128' }),
      nativeToScVal(daily102, { type: 'i128' }),
      allowedMerchantsScVal,
    ],
    rpcUrl: cli.rpcUrl,
    networkPassphrase,
  });
  console.log(`  register_agent #102 (Data Fetcher, 1 XLM/tx, 5 XLM/day)  -> tx=${reg102Tx.txHash}`);

  // Public deployment manifest (ZERO secrets — safe to commit to Git)
  const deployment = {
    project: 'BellGuard',
    deployedAt: new Date().toISOString(),
    network: 'testnet',
    networkPassphrase,
    protocolVersion: versionInfo.protocolVersion,
    rpcUrl: cli.rpcUrl,
    wasmSha256,
    contractId,
    explorerContractUrl: explorerContractUrl(contractId),
    paymentToken: xlmSac,
    adminAddress: adminKp.publicKey(),
    merchantAddress: merchantKp.publicKey(),
    rogueMerchantAddress: rogueKp.publicKey(),
    initialDepositXlm: formatXlm(depositStroops),
    initialDepositStroops: depositStroops.toString(),
    agents: [
      {
        agentId: 101,
        name: 'Research Bot',
        muxedAddress: mux101,
        pqAlgorithm: 'ML-DSA-44 (FIPS 204)',
        pqPubkeyBytes: keys101.publicKey.length,
        pqPubkeySha256: sha256(keys101.publicKey).toString('hex'),
        perTxLimitStroops: perTx101.toString(),
        perTxLimitXlm: formatXlm(perTx101),
        dailyLimitStroops: daily101.toString(),
        dailyLimitXlm: formatXlm(daily101),
        allowedMerchants: [merchantKp.publicKey()],
      },
      {
        agentId: 102,
        name: 'Data Fetcher',
        muxedAddress: mux102,
        pqAlgorithm: 'ML-DSA-44 (FIPS 204)',
        pqPubkeyBytes: keys102.publicKey.length,
        pqPubkeySha256: sha256(keys102.publicKey).toString('hex'),
        perTxLimitStroops: perTx102.toString(),
        perTxLimitXlm: formatXlm(perTx102),
        dailyLimitStroops: daily102.toString(),
        dailyLimitXlm: formatXlm(daily102),
        allowedMerchants: [merchantKp.publicKey()],
      },
    ],
    transactions: {
      uploadWasm: uploadTx
        ? { txHash: uploadTx.txHash, ledger: uploadTx.ledger, explorerUrl: uploadTx.explorerUrl }
        : null,
      deployContract: deployTx
        ? { txHash: deployTx.txHash, ledger: deployTx.ledger, explorerUrl: deployTx.explorerUrl }
        : null,
      init: { txHash: initTx.txHash, ledger: initTx.ledger, explorerUrl: initTx.explorerUrl },
      deposit: { txHash: depositTx.txHash, ledger: depositTx.ledger, explorerUrl: depositTx.explorerUrl },
      registerAgent101: { txHash: reg101Tx.txHash, ledger: reg101Tx.ledger, explorerUrl: reg101Tx.explorerUrl },
      registerAgent102: { txHash: reg102Tx.txHash, ledger: reg102Tx.ledger, explorerUrl: reg102Tx.explorerUrl },
    },
  };

  const deploymentPath = path.join(ROOT_DIR, 'deployment.json');
  fs.writeFileSync(deploymentPath, `${JSON.stringify(deployment, null, 2)}\n`, 'utf8');

  // Secrets stored strictly in gitignored .env.local
  const envLocalPath = path.join(ROOT_DIR, '.env.local');
  writeEnvLocal(envLocalPath, {
    BELLGUARD_CONTRACT_ID: contractId,
    STELLAR_RPC_URL: cli.rpcUrl,
    STELLAR_NETWORK_PASSPHRASE: `"${networkPassphrase}"`,
    ADMIN_SECRET: adminKp.secret(),
    RELAYER_SECRET: adminKp.secret(),
    MERCHANT_ADDRESS: merchantKp.publicKey(),
    MERCHANT_SECRET: merchantKp.secret(),
    ROGUE_MERCHANT_ADDRESS: rogueKp.publicKey(),
    ROGUE_MERCHANT_SECRET: rogueKp.secret(),
    AGENT_101_PQ_SEED_HEX: keys101.seedHex,
    AGENT_101_PQ_SECRET_HEX: keys101.secretKeyHex,
    AGENT_102_PQ_SEED_HEX: keys102.seedHex,
    AGENT_102_PQ_SECRET_HEX: keys102.secretKeyHex,
  });

  console.log('\n=========================================================');
  console.log('Deployment Complete! Public manifest saved to deployment.json');
  console.log('Secret keys saved ONLY to gitignored .env.local');
  console.log('---------------------------------------------------------');
  console.log(`Contract ID      : ${contractId}`);
  console.log(`Contract Explorer: ${deployment.explorerContractUrl}`);
  console.log(`Agent #101 (W...): ${mux101}`);
  console.log(`Agent #102 (W...): ${mux102}`);
  console.log(`Init Tx          : ${initTx.explorerUrl}`);
  console.log(`Deposit Tx       : ${depositTx.explorerUrl}`);
  console.log(`Register #101 Tx : ${reg101Tx.explorerUrl}`);
  console.log(`Register #102 Tx : ${reg102Tx.explorerUrl}`);
  console.log('=========================================================\n');
}

main().catch((err) => {
  console.error('\n[DEPLOY FAILED]', err?.stack || err);
  process.exit(1);
});
