import assert from 'node:assert/strict';
import { createBellGuardServer } from './server.mjs';

function parseArgs(argv) {
  const opts = { baseUrl: '', agentId: 101 };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--url' && argv[i + 1]) opts.baseUrl = argv[++i].replace(/\/+$/, '');
    if (argv[i] === '--agent' && argv[i + 1]) opts.agentId = Number(argv[++i]);
  }
  return opts;
}

async function fetchJson(url, init = {}) {
  const res = await fetch(url, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init.headers || {}),
    },
  });
  const body = await res.json().catch(() => null);
  return { status: res.status, headers: res.headers, body };
}

function pad(str, len) {
  const s = String(str ?? '');
  return s.length >= len ? s.slice(0, len - 1) + ' ' : s.padEnd(len, ' ');
}

async function main() {
  const cli = parseArgs(process.argv.slice(2));
  let baseUrl = cli.baseUrl;
  let embeddedServer = null;

  if (!baseUrl) {
    const created = createBellGuardServer();
    embeddedServer = created.server;
    await new Promise((resolve) => embeddedServer.listen(0, '127.0.0.1', resolve));
    const addr = embeddedServer.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  }

  const rows = [];
  let failures = 0;

  try {
    console.log('\nBellGuard — End-to-End Post-Quantum x402 & Policy Guard Verification');
    console.log('====================================================================');

    const statusBefore = await fetchJson(`${baseUrl}/api/status`);
    assert.equal(statusBefore.status, 200, 'GET /api/status must return HTTP 200');
    const st0 = statusBefore.body;
    const mode = st0.mode;

    console.log(`  Endpoint    : ${baseUrl}`);
    console.log(`  Mode        : ${mode === 'testnet-live' ? 'TESTNET LIVE (Real Stellar Protocol 30 RPC)' : 'LOCAL SIM (Deterministic Fallback — BELLGUARD_CONTRACT_ID unset)'}`);
    console.log(`  Contract ID : ${st0.contractId}`);
    if (st0.explorerContractUrl) {
      console.log(`  Explorer    : ${st0.explorerContractUrl}`);
    }
    console.log(`  Vault Bal   : ${st0.vaultBalanceXlm} XLM | Settled: ${st0.totalSettledXlm} XLM | TxCount: ${st0.txCount}`);
    for (const a of st0.agents) {
      console.log(`  Agent #${a.agentId}  : ${a.name} | active=${a.active} | nonce=${a.nonce} | ${a.muxedAddress}`);
    }
    console.log('');

    const targetAgent = st0.agents.find((a) => a.agentId === cli.agentId) || st0.agents[0];
    assert.ok(targetAgent, 'At least one registered CAP-84 agent is required');
    const agentId = targetAgent.agentId;
    const initialNonce = targetAgent.nonce;

    // Proof 0: Direct HTTP 402 paywall check
    {
      const r402 = await fetchJson(`${baseUrl}/api/x402/intel?probe=e2e`);
      const hdr = r402.headers.get('x-payment-required');
      assert.equal(r402.status, 402, 'Unpaid /api/x402/intel must return HTTP 402');
      assert.ok(hdr, 'HTTP 402 must include X-Payment-Required header');
      const parsedHdr = JSON.parse(hdr);
      assert.equal(parsedHdr.contractId, st0.contractId);
      assert.equal(parsedHdr.mldsaContext, 'bellguard-p30-v1');
      assert.equal(parsedHdr.payloadBytes, 160);
      rows.push({
        scenario: 'http_402_challenge',
        mode,
        verdict: 'HTTP 402 ISSUED',
        detail: `amount=${parsedHdr.amountXlm} XLM, ctx=${parsedHdr.mldsaContext}`,
        link: '-',
        proof: 'PASS',
      });
    }

    // Scenario 1: authorized_x402
    let authorizedTxHash = '';
    try {
      const r = await fetchJson(`${baseUrl}/api/demo/scenario`, {
        method: 'POST',
        body: JSON.stringify({ scenario: 'authorized_x402', agentId }),
      });
      assert.equal(r.status, 200);
      assert.equal(r.body.mode, mode);
      assert.equal(r.body.settled, true, `Expected authorized_x402 to settle, got: ${r.body.errorMessage}`);
      assert.equal(r.body.x402UnlockHttpStatus, 200, 'Expected x402 API unlock HTTP 200');
      assert.equal(r.body.unlockedResponse?.unlocked, true);
      assert.equal(r.body.payloadBytes, 160);
      assert.equal(r.body.signatureBytes, 2420);
      assert.ok(r.body.txHash && r.body.txHash.length === 64);
      authorizedTxHash = r.body.txHash;

      // Verify state incremented nonce & txCount
      const stAfter = (await fetchJson(`${baseUrl}/api/status`)).body;
      const agentAfter = stAfter.agents.find((a) => a.agentId === agentId);
      assert.equal(agentAfter.nonce, initialNonce + 1, 'Agent nonce must increment after authorized settlement');
      assert.equal(stAfter.txCount, st0.txCount + 1, 'Vault txCount must increment after authorized settlement');

      // Verify receipt replay against /api/x402/intel is rejected
      const replayRes = await fetchJson(`${baseUrl}${r.body.challenge.endpoint}`, {
        headers: { 'X-Payment-Tx': authorizedTxHash },
      });
      assert.equal(replayRes.status, 402, 'Replayed X-Payment-Tx receipt must be rejected with HTTP 402');

      rows.push({
        scenario: 'authorized_x402',
        mode,
        verdict: 'SETTLED + UNLOCKED',
        detail: `${r.body.amountXlm} XLM -> HTTP 200`,
        link: r.body.explorerUrl || `local-sim:${authorizedTxHash.slice(0, 16)}...`,
        proof: 'PASS',
      });
    } catch (err) {
      failures += 1;
      rows.push({
        scenario: 'authorized_x402',
        mode,
        verdict: 'ERROR',
        detail: err.message,
        link: '-',
        proof: 'FAIL',
      });
    }

    // Scenario 2: over_per_tx_limit
    try {
      const r = await fetchJson(`${baseUrl}/api/demo/scenario`, {
        method: 'POST',
        body: JSON.stringify({ scenario: 'over_per_tx_limit', agentId }),
      });
      assert.equal(r.status, 200);
      assert.equal(r.body.mode, mode);
      assert.equal(r.body.settled, false, 'Oversized spend must be rejected');
      assert.match(String(r.body.errorCode), /ExceedsPerTxLimit|#6/i);
      assert.equal(r.body.unlockedResponse, null);

      rows.push({
        scenario: 'over_per_tx_limit',
        mode,
        verdict: 'BLOCKED (POLICY)',
        detail: r.body.errorCode,
        link: r.body.explorerUrl || 'rejected pre-transfer',
        proof: 'PASS',
      });
    } catch (err) {
      failures += 1;
      rows.push({
        scenario: 'over_per_tx_limit',
        mode,
        verdict: 'ERROR',
        detail: err.message,
        link: '-',
        proof: 'FAIL',
      });
    }

    // Scenario 3: rogue_merchant
    try {
      const r = await fetchJson(`${baseUrl}/api/demo/scenario`, {
        method: 'POST',
        body: JSON.stringify({ scenario: 'rogue_merchant', agentId }),
      });
      assert.equal(r.status, 200);
      assert.equal(r.body.mode, mode);
      assert.equal(r.body.settled, false, 'Rogue merchant must be rejected');
      assert.match(String(r.body.errorCode), /MerchantNotAllowed|#5/i);
      assert.equal(r.body.unlockedResponse, null);

      rows.push({
        scenario: 'rogue_merchant',
        mode,
        verdict: 'BLOCKED (WHITELIST)',
        detail: r.body.errorCode,
        link: r.body.explorerUrl || 'rejected pre-transfer',
        proof: 'PASS',
      });
    } catch (err) {
      failures += 1;
      rows.push({
        scenario: 'rogue_merchant',
        mode,
        verdict: 'ERROR',
        detail: err.message,
        link: '-',
        proof: 'FAIL',
      });
    }

    // Scenario 4: tampered_mldsa_sig
    try {
      const r = await fetchJson(`${baseUrl}/api/demo/scenario`, {
        method: 'POST',
        body: JSON.stringify({ scenario: 'tampered_mldsa_sig', agentId }),
      });
      assert.equal(r.status, 200);
      assert.equal(r.body.mode, mode);
      assert.equal(r.body.settled, false, '1-byte tampered ML-DSA-44 sig must trigger CAP-87 panic');
      assert.equal(r.body.tampered, true);
      assert.match(String(r.body.errorCode), /CAP87|ML_DSA|MlDsa44/i);
      assert.equal(r.body.unlockedResponse, null);

      rows.push({
        scenario: 'tampered_mldsa_sig',
        mode,
        verdict: 'BLOCKED (CAP-87)',
        detail: r.body.errorCode,
        link: r.body.explorerUrl || 'host crypto panic',
        proof: 'PASS',
      });
    } catch (err) {
      failures += 1;
      rows.push({
        scenario: 'tampered_mldsa_sig',
        mode,
        verdict: 'ERROR',
        detail: err.message,
        link: '-',
        proof: 'FAIL',
      });
    }

    // Scenario 5 (Bonus): Circuit breaker pause & resume on Agent #102
    const breakerAgent = st0.agents.find((a) => a.agentId === 102) || targetAgent;
    try {
      const pauseRes = await fetchJson(`${baseUrl}/api/agent/toggle`, {
        method: 'POST',
        body: JSON.stringify({ agentId: breakerAgent.agentId, active: false }),
      });
      assert.equal(pauseRes.status, 200);
      assert.equal(pauseRes.body.active, false);

      const blockedRes = await fetchJson(`${baseUrl}/api/demo/scenario`, {
        method: 'POST',
        body: JSON.stringify({ scenario: 'authorized_x402', agentId: breakerAgent.agentId }),
      });
      assert.equal(blockedRes.body.settled, false, 'Paused agent must be blocked');
      assert.match(String(blockedRes.body.errorCode), /AgentPaused|#4/i);

      const resumeRes = await fetchJson(`${baseUrl}/api/agent/toggle`, {
        method: 'POST',
        body: JSON.stringify({ agentId: breakerAgent.agentId, active: true }),
      });
      assert.equal(resumeRes.status, 200);
      assert.equal(resumeRes.body.active, true);

      rows.push({
        scenario: `circuit_breaker_#${breakerAgent.agentId}`,
        mode,
        verdict: 'PAUSED -> RESUMED',
        detail: blockedRes.body.errorCode,
        link: resumeRes.body.explorerUrl || 'local-sim toggle ok',
        proof: 'PASS',
      });
    } catch (err) {
      failures += 1;
      rows.push({
        scenario: `circuit_breaker_#${breakerAgent.agentId}`,
        mode,
        verdict: 'ERROR',
        detail: err.message,
        link: '-',
        proof: 'FAIL',
      });
    }

    // Print crisp proof table
    console.log(
      `${pad('SCENARIO', 22)} | ${pad('MODE', 13)} | ${pad('VERDICT', 20)} | ${pad('CONTRACT / RESULT', 28)} | ${pad('PROOF', 6)} | PROOF LINK / RECEIPT`,
    );
    console.log('-'.repeat(130));
    for (const row of rows) {
      console.log(
        `${pad(row.scenario, 22)} | ${pad(row.mode, 13)} | ${pad(row.verdict, 20)} | ${pad(row.detail, 28)} | ${pad(row.proof, 6)} | ${row.link}`,
      );
    }
    console.log('-'.repeat(130));
    console.log(
      `Result: ${rows.filter((r) => r.proof === 'PASS').length}/${rows.length} assertions passed (${failures} failed)\n`,
    );

    if (failures > 0) process.exitCode = 1;
  } finally {
    if (embeddedServer) {
      await new Promise((resolve) => embeddedServer.close(resolve));
    }
  }
}

main().catch((err) => {
  console.error('\n[E2E FAILED]', err?.stack || err);
  process.exit(1);
});
