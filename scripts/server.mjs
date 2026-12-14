import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Keypair } from '@stellar/stellar-sdk';
import {
  LocalVaultSimulator,
  MLDSA_CONTEXT_STRING,
  STROOPS_PER_XLM,
  X402_PAYLOAD_BYTES,
  computeResourceHash,
  encodeAgentMuxedContract,
  fetchVaultState,
  formatXlm,
  generatePqAgentKeys,
  loadRuntimeConfig,
  setAgentActiveOnTestnet,
  settleX402OnTestnet,
  sha256,
  signX402Payment,
  toUint8Array,
  verifyX402PaymentReceipt,
} from '../src/sdk/bellguard.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const WEB_DIR = path.join(ROOT_DIR, 'apps', 'web');

const X402_INTEL_PRICE_STROOPS = 5_000_000n; // 0.5 XLM per intel request
const MAX_RECENT_RECEIPTS = 50;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
};

function sendJson(res, statusCode, data, extraHeaders = {}) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('Invalid JSON request body'));
      }
    });
    req.on('error', reject);
  });
}

function resolveAgentPqSecret(config, localSim, agentId) {
  const id = Number(agentId);
  if (config.mode === 'local-sim') {
    const keys = localSim.getAgentKeys(id);
    if (!keys) throw new Error(`No local simulator ML-DSA-44 keys for Agent #${id}`);
    return keys.secretKey;
  }

  const secretHex =
    id === 101
      ? config.agent101PqSecretHex
      : id === 102
        ? config.agent102PqSecretHex
        : config.env[`AGENT_${id}_PQ_SECRET_HEX`] || '';
  if (secretHex) {
    return Buffer.from(toUint8Array(secretHex, 2560, `AGENT_${id}_PQ_SECRET_HEX`));
  }

  const seedHex =
    id === 101
      ? config.agent101PqSeedHex
      : id === 102
        ? config.agent102PqSeedHex
        : config.env[`AGENT_${id}_PQ_SEED_HEX`] || '';
  if (seedHex) {
    return generatePqAgentKeys(seedHex).secretKey;
  }

  throw new Error(
    `Missing ML-DSA-44 secret key for Agent #${id} in .env/.env.local (set AGENT_${id}_PQ_SECRET_HEX or AGENT_${id}_PQ_SEED_HEX)`,
  );
}

function resolveRogueMerchant(config, localSim) {
  if (config.mode === 'local-sim') return localSim.rogueMerchantAddress;
  if (config.env.ROGUE_MERCHANT_ADDRESS) return config.env.ROGUE_MERCHANT_ADDRESS;
  if (config.deployment?.rogueMerchantAddress) return config.deployment.rogueMerchantAddress;
  return Keypair.fromRawEd25519Seed(sha256(Buffer.from('bellguard-rogue-merchant-v1'))).publicKey();
}

function serveStaticFile(res, pathname) {
  const cleanRel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const resolved = path.resolve(WEB_DIR, cleanRel);
  if (!resolved.startsWith(WEB_DIR + path.sep) && resolved !== WEB_DIR) {
    sendJson(res, 403, { error: 'Forbidden path' });
    return;
  }
  if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    sendJson(res, 404, { error: `Not found: ${pathname}` });
    return;
  }
  const ext = path.extname(resolved).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const content = fs.readFileSync(resolved);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Cache-Control': 'no-cache',
  });
  res.end(content);
}

export function createBellGuardServer(overrides = {}) {
  const config = { ...loadRuntimeConfig(ROOT_DIR), ...overrides };
  const isLive = config.mode === 'testnet-live';
  const localSim = isLive
    ? null
    : new LocalVaultSimulator({ networkPassphrase: config.networkPassphrase });

  const recentReceipts = [];
  const consumedTxHashes = new Set();

  function pushReceipt(receipt) {
    recentReceipts.unshift(receipt);
    if (recentReceipts.length > MAX_RECENT_RECEIPTS) {
      recentReceipts.length = MAX_RECENT_RECEIPTS;
    }
  }

  async function getActiveStatus() {
    const state = await fetchVaultState({
      contractId: isLive ? config.contractId : '',
      rpcUrl: config.rpcUrl,
      networkPassphrase: config.networkPassphrase,
      merchantAddress: config.merchantAddress,
      localSimStore: localSim,
    });
    return {
      ...state,
      recentReceipts: recentReceipts.slice(0, 15),
    };
  }

  async function getCanonicalMerchant() {
    if (!isLive) return localSim.merchantAddress;
    if (config.merchantAddress) return config.merchantAddress;
    const st = await getActiveStatus();
    return st.merchantAddress || '';
  }

  function buildCanonicalResourceUrl(reqUrl) {
    return `https://bellguard.stellar.local${reqUrl}`;
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    // CORS headers for local developer tools
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Payment-Tx, Accept');
    res.setHeader('Access-Control-Expose-Headers', 'X-Payment-Required');

    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      // 1. GET /api/status — Live Testnet or Local-Sim vault stats + CAP-84 agents
      if (method === 'GET' && pathname === '/api/status') {
        const status = await getActiveStatus();
        sendJson(res, 200, status);
        return;
      }

      // 2. GET /api/x402/intel — Real HTTP 402 Payment Required paywall verified against Testnet RPC
      if (method === 'GET' && pathname === '/api/x402/intel') {
        const merchant = await getCanonicalMerchant();
        const activeContractId = isLive ? config.contractId : localSim.contractId;
        const resourceUrl = buildCanonicalResourceUrl(req.url || '/api/x402/intel');
        const resourceHash = computeResourceHash(resourceUrl).toString('hex');

        const paymentChallenge = {
          scheme: 'stellar-soroban-x402-p30',
          mode: config.mode,
          network: config.networkPassphrase,
          rpcUrl: isLive ? config.rpcUrl : null,
          contractId: activeContractId,
          merchant,
          amountStroops: X402_INTEL_PRICE_STROOPS.toString(),
          amountXlm: formatXlm(X402_INTEL_PRICE_STROOPS),
          endpoint: req.url || '/api/x402/intel',
          resourceUrl,
          resourceHash,
          signatureAlgorithm: 'ML-DSA-44',
          mldsaContext: MLDSA_CONTEXT_STRING,
          payloadBytes: X402_PAYLOAD_BYTES,
        };

        const paymentTxHeader = req.headers['x-payment-tx'];
        const txHash = Array.isArray(paymentTxHeader)
          ? paymentTxHeader[0]
          : paymentTxHeader || '';

        if (!txHash) {
          sendJson(
            res,
            402,
            {
              error: 'Payment Required',
              code: 'HTTP_402_PAYMENT_REQUIRED',
              mode: config.mode,
              message: `Settle ${paymentChallenge.amountXlm} XLM via BellGuardVault::pay_x402 and retry with X-Payment-Tx header.`,
              paymentRequired: paymentChallenge,
            },
            {
              'X-Payment-Required': JSON.stringify(paymentChallenge),
            },
          );
          return;
        }

        const cleanHash = txHash.trim().toLowerCase();
        if (consumedTxHashes.has(cleanHash)) {
          sendJson(
            res,
            402,
            {
              error: 'Payment Receipt Already Consumed',
              code: 'RECEIPT_REPLAY_REJECTED',
              mode: config.mode,
              txHash: cleanHash,
              paymentRequired: paymentChallenge,
            },
            {
              'X-Payment-Required': JSON.stringify(paymentChallenge),
            },
          );
          return;
        }

        const verification = await verifyX402PaymentReceipt({
          txHash: cleanHash,
          contractId: isLive ? config.contractId : '',
          expectedMerchant: merchant,
          expectedAmountStroops: X402_INTEL_PRICE_STROOPS,
          expectedResourceHash: resourceHash,
          rpcUrl: config.rpcUrl,
          localSimStore: localSim,
        });

        if (!verification.valid) {
          sendJson(
            res,
            402,
            {
              error: 'Payment Verification Failed',
              code: 'PAYMENT_VERIFICATION_FAILED',
              mode: config.mode,
              reason: verification.reason,
              paymentRequired: paymentChallenge,
            },
            {
              'X-Payment-Required': JSON.stringify(paymentChallenge),
            },
          );
          return;
        }

        consumedTxHashes.add(cleanHash);
        sendJson(res, 200, {
          ok: true,
          unlocked: true,
          mode: config.mode,
          simulated: !isLive,
          resource: pathname,
          verifiedReceipt: verification.receipt,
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
        });
        return;
      }

      // 3. POST /api/agent/toggle — Emergency circuit-breaker pause/resume
      if (method === 'POST' && pathname === '/api/agent/toggle') {
        const body = await readJsonBody(req);
        const agentId = Number(body.agentId);
        if (!Number.isInteger(agentId) || agentId < 0) {
          sendJson(res, 400, { error: 'Invalid agentId', mode: config.mode });
          return;
        }

        let nextActive = body.active;
        if (typeof nextActive !== 'boolean') {
          const st = await getActiveStatus();
          const current = st.agents.find((a) => a.agentId === agentId);
          if (!current) {
            sendJson(res, 404, { error: `Agent #${agentId} not found`, mode: config.mode });
            return;
          }
          nextActive = !current.active;
        }

        const result = await setAgentActiveOnTestnet({
          contractId: isLive ? config.contractId : '',
          adminSecret: config.adminSecret,
          agentId,
          active: nextActive,
          rpcUrl: config.rpcUrl,
          networkPassphrase: config.networkPassphrase,
          localSimStore: localSim,
        });

        sendJson(res, 200, result);
        return;
      }

      // 4. POST /api/demo/scenario — Execute one of 4 live/local-sim x402 security scenarios
      if (method === 'POST' && pathname === '/api/demo/scenario') {
        const startedAt = performance.now();
        const body = await readJsonBody(req);
        const scenario = String(body.scenario || 'authorized_x402');
        const agentId = Number(body.agentId ?? 101);

        const validScenarios = new Set([
          'authorized_x402',
          'over_per_tx_limit',
          'rogue_merchant',
          'tampered_mldsa_sig',
        ]);
        if (!validScenarios.has(scenario)) {
          sendJson(res, 400, {
            error: `Unsupported scenario "${scenario}". Expected one of: ${Array.from(validScenarios).join(', ')}`,
            mode: config.mode,
          });
          return;
        }

        // Step 1: Perform a REAL HTTP 402 request to our own /api/x402/intel endpoint
        const addr = server.address();
        const port = typeof addr === 'object' && addr ? addr.port : config.port;
        const intelPath = `/api/x402/intel?scenario=${encodeURIComponent(scenario)}&agent=${agentId}&nonce_ts=${Date.now()}`;
        const localBase = `http://127.0.0.1:${port}`;
        const challengeRes = await fetch(`${localBase}${intelPath}`, {
          headers: { Accept: 'application/json' },
        });
        const challengeHeaderRaw = challengeRes.headers.get('x-payment-required');
        if (challengeRes.status !== 402 || !challengeHeaderRaw) {
          throw new Error(`Expected HTTP 402 with X-Payment-Required header, got HTTP ${challengeRes.status}`);
        }
        const challenge = JSON.parse(challengeHeaderRaw);

        // Step 2: Load current on-chain (or local-sim) agent state & craft ML-DSA-44 signature
        const currentState = await getActiveStatus();
        const agent = currentState.agents.find((a) => a.agentId === agentId);
        if (!agent) {
          sendJson(res, 404, {
            error: `Agent #${agentId} is not registered on vault`,
            mode: config.mode,
          });
          return;
        }

        const activeContractId = isLive ? config.contractId : localSim.contractId;
        const muxedAddress = encodeAgentMuxedContract(activeContractId, BigInt(agentId));
        const pqSecretKey = resolveAgentPqSecret(config, localSim, agentId);

        let targetMerchant = challenge.merchant;
        let amountStroops = BigInt(challenge.amountStroops);
        let tampered = false;

        if (scenario === 'over_per_tx_limit') {
          amountStroops = BigInt(agent.perTxLimitStroops) + 10_000_000n; // +1 XLM above per-tx limit
        } else if (scenario === 'rogue_merchant') {
          targetMerchant = resolveRogueMerchant(config, localSim);
        } else if (scenario === 'tampered_mldsa_sig') {
          tampered = true;
        }

        const signed = signX402Payment({
          networkPassphrase: config.networkPassphrase,
          contractId: activeContractId,
          merchantAddress: targetMerchant,
          agentId,
          amountStroops,
          nonce: BigInt(agent.nonce),
          resourceHash: Buffer.from(challenge.resourceHash, 'hex'),
          pqSecretKey,
        });

        const submissionSignature = Buffer.from(signed.signature);
        if (tampered) {
          submissionSignature[0] ^= 0xff;
        }

        const signingMeta = {
          agentId,
          muxedAddress,
          nonce: agent.nonce,
          payloadBytes: signed.payload.length,
          signatureBytes: submissionSignature.length,
          signaturePreview: `${submissionSignature.subarray(0, 14).toString('hex')}...`,
          context: MLDSA_CONTEXT_STRING,
          resourceHash: challenge.resourceHash,
          tampered,
        };

        // Step 3: Settle via Soroban RPC (or LocalVaultSimulator in local-sim mode)
        try {
          const settlement = await settleX402OnTestnet({
            contractId: isLive ? config.contractId : '',
            relayerSecret: config.relayerSecret,
            agentId,
            merchantAddress: targetMerchant,
            amountStroops,
            nonce: BigInt(agent.nonce),
            resourceHash: Buffer.from(challenge.resourceHash, 'hex'),
            pqSignature: submissionSignature,
            rpcUrl: config.rpcUrl,
            networkPassphrase: config.networkPassphrase,
            localSimStore: localSim,
          });

          // Step 4: Replay GET /api/x402/intel with X-Payment-Tx header to unlock paid resource!
          const unlockedRes = await fetch(`${localBase}${intelPath}`, {
            headers: {
              Accept: 'application/json',
              'X-Payment-Tx': settlement.txHash,
            },
          });
          const unlockedBody = await unlockedRes.json().catch(() => null);
          const durationMs = Math.round(performance.now() - startedAt);

          const receipt = {
            id: `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
            timestamp: new Date().toISOString(),
            ok: true,
            settled: true,
            mode: config.mode,
            simulated: !isLive,
            scenario,
            agentId,
            muxedAddress,
            merchant: targetMerchant,
            amountStroops: amountStroops.toString(),
            amountXlm: formatXlm(amountStroops),
            nonce: agent.nonce,
            resourceHash: challenge.resourceHash,
            payloadBytes: signed.payload.length,
            signatureBytes: submissionSignature.length,
            tampered,
            txHash: settlement.txHash,
            ledger: settlement.ledger,
            explorerUrl: settlement.explorerUrl,
            challenge: {
              ...challenge,
              httpStatus: 402,
              merchant: targetMerchant,
              amountStroops: amountStroops.toString(),
              amountXlm: formatXlm(amountStroops),
            },
            signing: signingMeta,
            settlement,
            x402UnlockHttpStatus: unlockedRes.status,
            unlockedResponse: unlockedBody,
            durationMs,
          };

          pushReceipt(receipt);
          sendJson(res, 200, receipt);
          return;
        } catch (err) {
          const durationMs = Math.round(performance.now() - startedAt);
          const errorCode = err?.errorName
            ? typeof err.errorCode === 'number'
              ? `${err.errorName} (#${err.errorCode})`
              : String(err.errorCode || err.errorName)
            : String(err?.errorCode || 'ON_CHAIN_REJECTED');
          const errorMessage = err?.errorDetail || err?.message || 'Transaction rejected by BellGuard vault';

          const receipt = {
            id: `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
            timestamp: new Date().toISOString(),
            ok: false,
            settled: false,
            blocked: true,
            mode: config.mode,
            simulated: !isLive,
            scenario,
            agentId,
            muxedAddress,
            merchant: targetMerchant,
            amountStroops: amountStroops.toString(),
            amountXlm: formatXlm(amountStroops),
            nonce: agent.nonce,
            resourceHash: challenge.resourceHash,
            payloadBytes: signed.payload.length,
            signatureBytes: submissionSignature.length,
            tampered,
            txHash: err?.txHash || '',
            ledger: null,
            explorerUrl: err?.explorerUrl || null,
            errorCode,
            errorName: err?.errorName || errorCode,
            contractErrorNumeric: typeof err?.errorCode === 'number' ? err.errorCode : null,
            errorMessage,
            challenge: {
              ...challenge,
              httpStatus: 402,
              merchant: targetMerchant,
              amountStroops: amountStroops.toString(),
              amountXlm: formatXlm(amountStroops),
            },
            signing: signingMeta,
            settlement: {
              ok: false,
              mode: config.mode,
              stage: err?.stage || (isLive ? 'simulation' : 'local-sim'),
              category: err?.category || 'contract-policy',
              errorCode,
              error: errorMessage,
            },
            unlockedResponse: null,
            durationMs,
          };

          pushReceipt(receipt);
          sendJson(res, 200, receipt);
          return;
        }
      }

      // 5. Static frontend files under apps/web/
      if (method === 'GET' || method === 'HEAD') {
        serveStaticFile(res, pathname);
        return;
      }

      sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, mode: config.mode });
    } catch (err) {
      sendJson(res, 500, {
        error: err?.message || 'Internal server error',
        mode: config.mode,
      });
    }
  });

  return { server, config, localSim };
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  const { server, config } = createBellGuardServer();
  const port = config.port || 3000;
  server.listen(port, '0.0.0.0', () => {
    console.log('\n==============================================================');
    console.log('BellGuard — Post-Quantum AI Agent Vault & x402 Facilitator');
    console.log('==============================================================');
    console.log(`  Dashboard UI : http://localhost:${port}`);
    console.log(`  Mode         : ${config.mode === 'testnet-live' ? 'TESTNET LIVE (Stellar Protocol 30 RPC)' : 'LOCAL SIM (Deterministic Fallback — BELLGUARD_CONTRACT_ID unset)'}`);
    if (config.contractId) {
      console.log(`  Contract ID  : ${config.contractId}`);
      console.log(`  RPC Endpoint : ${config.rpcUrl}`);
    } else {
      console.log('  Tip          : Deploy to Testnet (`npm run deploy:testnet`) or set BELLGUARD_CONTRACT_ID in .env for live mode.');
    }
    console.log('  API Routes   : GET /api/status | GET /api/x402/intel | POST /api/demo/scenario | POST /api/agent/toggle');
    console.log('==============================================================\n');
  });
}
