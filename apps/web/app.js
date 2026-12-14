// BellGuard Interactive Web Dashboard — Zero-Build-Step Vanilla ES Module
// Consumes Agent 03 server API:
//   GET  /api/status
//   POST /api/agent/toggle    { agentId, active }
//   POST /api/demo/scenario   { scenario, agentId }

const STROOPS_PER_XLM = 10_000_000;

const SCENARIO_META = {
  authorized_x402: {
    label: 'Valid Post-Quantum x402 Payment (CAP-87 + CAP-84)',
    shortLabel: 'AUTHORIZED x402',
    expectedBlocked: false,
  },
  over_per_tx_limit: {
    label: 'Policy Guard Test: Exceed Per-Tx Limit',
    shortLabel: 'OVER PER-TX LIMIT',
    expectedBlocked: true,
    guardType: 'policy',
  },
  rogue_merchant: {
    label: 'Policy Guard Test: Unauthorized Merchant',
    shortLabel: 'ROGUE MERCHANT',
    expectedBlocked: true,
    guardType: 'policy',
  },
  tampered_mldsa_sig: {
    label: 'CAP-87 Quantum Guard Test: Tampered 1-Byte ML-DSA-44 Signature',
    shortLabel: 'TAMPERED ML-DSA-44',
    expectedBlocked: true,
    guardType: 'quantum',
  },
};

const state = {
  status: null,
  selectedAgentId: 101,
  receipts: [],
  busyScenario: null,
  togglingAgentIds: new Set(),
  pipelineTimer: null,
};

const dom = {
  modeBadge: document.getElementById('modeBadge'),
  modeBadgeText: document.getElementById('modeBadgeText'),
  simBanner: document.getElementById('simBanner'),
  contractIdDisplay: document.getElementById('contractIdDisplay'),
  copyContractBtn: document.getElementById('copyContractBtn'),
  contractExplorerLink: document.getElementById('contractExplorerLink'),
  refreshBtn: document.getElementById('refreshBtn'),

  vaultBalanceValue: document.getElementById('vaultBalanceValue'),
  vaultBalanceSub: document.getElementById('vaultBalanceSub'),
  totalSettledValue: document.getElementById('totalSettledValue'),
  totalSettledSub: document.getElementById('totalSettledSub'),
  txCountValue: document.getElementById('txCountValue'),
  txCountSub: document.getElementById('txCountSub'),
  cryptoSpecSub: document.getElementById('cryptoSpecSub'),

  agentCountPill: document.getElementById('agentCountPill'),
  agentsContainer: document.getElementById('agentsContainer'),
  networkMeta: document.getElementById('networkMeta'),
  merchantMeta: document.getElementById('merchantMeta'),

  targetAgentSelect: document.getElementById('targetAgentSelect'),
  scenarioButtons: Array.from(document.querySelectorAll('.scenario-btn')),
  pipelineBar: document.getElementById('pipelineBar'),
  pipeSteps: Array.from(document.querySelectorAll('.pipe-step')),

  receiptCountPill: document.getElementById('receiptCountPill'),
  clearStreamBtn: document.getElementById('clearStreamBtn'),
  receiptStream: document.getElementById('receiptStream'),
  toastContainer: document.getElementById('toastContainer'),
};

// ---------------------------------------------------------------------------
// Formatting & Escaping Helpers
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

function formatXlmNumber(num) {
  const n = Number(num);
  if (!Number.isFinite(n)) return '0.00';
  if (Math.abs(n) >= 1000) {
    return n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }
  if (Math.abs(n) > 0 && Math.abs(n) < 0.01) {
    return n.toLocaleString('en-US', { minimumFractionDigits: 4, maximumFractionDigits: 7 });
  }
  return n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 4 });
}

function extractAmountPair(obj, baseKeys) {
  // Returns { xlm: number, stroops: number } from flexible server payload keys.
  for (const key of baseKeys) {
    const xlmVal = obj?.[`${key}Xlm`] ?? obj?.[`${key}_xlm`];
    const stroopsVal = obj?.[`${key}Stroops`] ?? obj?.[`${key}_stroops`];
    if (xlmVal !== undefined && xlmVal !== null) {
      const xlm = Number(xlmVal);
      const stroops =
        stroopsVal !== undefined && stroopsVal !== null
          ? Number(stroopsVal)
          : Math.round(xlm * STROOPS_PER_XLM);
      return { xlm, stroops };
    }
    if (stroopsVal !== undefined && stroopsVal !== null) {
      const stroops = Number(stroopsVal);
      return { xlm: stroops / STROOPS_PER_XLM, stroops };
    }
    const raw = obj?.[key];
    if (raw !== undefined && raw !== null) {
      if (typeof raw === 'string' && /xlm/i.test(raw)) {
        const parsed = parseFloat(raw);
        return { xlm: parsed, stroops: Math.round(parsed * STROOPS_PER_XLM) };
      }
      const num = Number(raw);
      if (Number.isFinite(num)) {
        // Heuristic: Soroban contract stores i128 stroops (1 XLM = 10,000,000 stroops).
        // If integer >= 100_000 (0.01 XLM) and no explicit XLM suffix, interpret as stroops.
        if (Number.isInteger(num) && Math.abs(num) >= 100_000) {
          return { xlm: num / STROOPS_PER_XLM, stroops: num };
        }
        return { xlm: num, stroops: Math.round(num * STROOPS_PER_XLM) };
      }
    }
  }
  return { xlm: 0, stroops: 0 };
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
  }, 3000);
}

async function copyText(text, label = 'Copied') {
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

// ---------------------------------------------------------------------------
// Normalizers for Server Payloads
// ---------------------------------------------------------------------------

function normalizeStatus(raw) {
  const modeRaw = String(raw?.mode ?? raw?.networkMode ?? raw?.executionMode ?? 'local_sim').toLowerCase();
  const isTestnetLive =
    raw?.isLive === true ||
    raw?.testnetLive === true ||
    modeRaw.includes('testnet') ||
    modeRaw === 'live';

  const contractId =
    raw?.contractId ??
    raw?.vault?.contractId ??
    raw?.contract?.id ??
    raw?.contractAddress ??
    '';

  const contractExplorerUrl =
    raw?.contractExplorerUrl ??
    raw?.explorerContractUrl ??
    raw?.explorerUrl ??
    raw?.vault?.explorerUrl ??
    (isTestnetLive && contractId && contractId.startsWith('C')
      ? `https://stellar.expert/explorer/testnet/contract/${contractId}`
      : '');

  const vaultObj = raw?.vault ?? raw ?? {};
  const statsObj = raw?.stats ?? raw?.vault ?? raw ?? {};

  const balance = extractAmountPair(vaultObj, ['vaultBalance', 'balance', 'xlmBalance']);
  const totalSettled = extractAmountPair(statsObj, ['totalSettled', 'settled', 'totalVolume']);
  const txCount = Number(
    statsObj?.txCount ?? statsObj?.tx_count ?? raw?.txCount ?? raw?.tx_count ?? 0,
  );

  const rawAgents = Array.isArray(raw?.agents)
    ? raw.agents
    : raw?.agents && typeof raw.agents === 'object'
      ? Object.values(raw.agents)
      : [];

  const agents = rawAgents.map((a) => {
    const id = Number(a?.agentId ?? a?.agent_id ?? a?.id ?? 0);
    const name =
      a?.name ??
      a?.label ??
      (id === 101 ? 'Research Bot' : id === 102 ? 'Data Fetcher' : `Agent #${id}`);
    const muxedAddress =
      a?.muxedAddress ??
      a?.muxed_address ??
      a?.muxedContractAddress ??
      a?.wAddress ??
      a?.address ??
      '--';
    const pqFingerprint =
      a?.pqPubkeyFingerprint ??
      a?.pqFingerprint ??
      a?.pubkeyFingerprint ??
      a?.mlDsaFingerprint ??
      a?.pq_pubkey_fingerprint ??
      (a?.pqPubkeyHex ? `${String(a.pqPubkeyHex).slice(0, 24)}...` : '--');

    const perTx = extractAmountPair(a, ['perTxLimit', 'per_tx_limit']);
    const daily = extractAmountPair(a, ['dailyLimit', 'daily_limit']);
    const spent = extractAmountPair(a, ['spentToday', 'spent_today']);

    const allowedMerchants = Array.isArray(a?.allowedMerchants ?? a?.allowed_merchants)
      ? a.allowedMerchants ?? a.allowed_merchants
      : [];

    return {
      agentId: id,
      name,
      role: a?.role ?? (id === 101 ? 'Autonomous Market Intel' : id === 102 ? 'High-Freq Telemetry' : 'AI Sub-Agent'),
      muxedAddress,
      pqFingerprint,
      perTxLimitXlm: perTx.xlm,
      perTxLimitStroops: perTx.stroops,
      dailyLimitXlm: daily.xlm,
      dailyLimitStroops: daily.stroops,
      spentTodayXlm: spent.xlm,
      spentTodayStroops: spent.stroops,
      nonce: Number(a?.nonce ?? 0),
      active: a?.active !== undefined ? Boolean(a.active) : true,
      allowedMerchants,
    };
  });

  const merchantAddress =
    raw?.merchantAddress ??
    raw?.merchant ??
    raw?.merchants?.allowed ??
    agents[0]?.allowedMerchants?.[0] ??
    '--';

  const networkLabel =
    raw?.networkLabel ??
    raw?.network ??
    (isTestnetLive ? 'Stellar Testnet · Protocol 30' : 'Local Simulator · Protocol 30 Rules');

  const protocolVersion = raw?.protocolVersion ?? raw?.protocol ?? 30;
  const latestLedger = raw?.latestLedger ?? raw?.ledger ?? null;

  const serverReceipts = raw?.receipts ?? raw?.recentReceipts ?? raw?.history ?? null;

  return {
    isTestnetLive,
    modeLabel: isTestnetLive
      ? `TESTNET LIVE · Protocol ${protocolVersion}`
      : 'LOCAL SIM · Protocol 30',
    contractId,
    contractExplorerUrl,
    balanceXlm: balance.xlm,
    balanceStroops: balance.stroops,
    totalSettledXlm: totalSettled.xlm,
    totalSettledStroops: totalSettled.stroops,
    txCount,
    agents,
    merchantAddress,
    networkLabel,
    latestLedger,
    cryptoSpec: raw?.cryptoSpec ?? '1312B PK · 2420B Sig · 160B Payload',
    serverReceipts: Array.isArray(serverReceipts) ? serverReceipts : null,
    raw,
  };
}

function normalizeReceipt(raw, fallbackScenario, fallbackAgentId, elapsedMs) {
  const scenario = raw?.scenario ?? fallbackScenario ?? 'authorized_x402';
  const meta = SCENARIO_META[scenario] ?? {
    label: raw?.title ?? scenario,
    shortLabel: String(scenario).toUpperCase(),
  };

  const challenge = raw?.challenge ?? raw?.x402Challenge ?? raw?.http402 ?? raw?.http402Challenge ?? {};
  const signing = raw?.signing ?? raw?.signature ?? raw?.mlDsa ?? raw?.pqSigning ?? {};
  const settlement = raw?.settlement ?? raw?.onChain ?? raw?.soroban ?? raw?.receipt ?? {};
  const unlocked =
    raw?.unlockedResponse ??
    raw?.unlockedData ??
    raw?.x402Response ??
    raw?.unlocked ??
    raw?.resource ??
    raw?.intel ??
    raw?.data ??
    null;

  const errorCode =
    raw?.errorName ??
    raw?.errorCode ??
    raw?.error?.name ??
    raw?.error?.code ??
    raw?.rejection?.errorName ??
    raw?.rejection?.code ??
    settlement?.errorName ??
    settlement?.errorCode ??
    raw?.guardError ??
    '';

  const errorMessage =
    raw?.errorDetail ??
    raw?.errorMessage ??
    raw?.error?.detail ??
    raw?.error?.message ??
    (typeof raw?.error === 'string' ? raw.error : '') ??
    raw?.rejection?.errorDetail ??
    raw?.rejection?.reason ??
    settlement?.errorDetail ??
    settlement?.error ??
    raw?.reason ??
    raw?.message ??
    '';

  let settled;
  if (typeof raw?.settled === 'boolean') {
    settled = raw.settled;
  } else if (typeof settlement?.settled === 'boolean') {
    settled = settlement.settled;
  } else if (typeof settlement?.ok === 'boolean') {
    settled = settlement.ok;
  } else if (
    raw?.blocked === true ||
    raw?.rejected === true ||
    /blocked|rejected|denied|failed/i.test(String(raw?.status ?? raw?.outcome ?? '')) ||
    Boolean(errorCode) ||
    Boolean(raw?.error) ||
    Boolean(raw?.rejection)
  ) {
    settled = false;
  } else {
    settled =
      raw?.ok === true ||
      raw?.success === true ||
      /settled|success|unlocked/i.test(String(raw?.status ?? raw?.outcome ?? ''));
  }

  const isQuantumBlock =
    !settled &&
    (raw?.category === 'cap87-crypto' ||
      settlement?.category === 'cap87-crypto' ||
      scenario === 'tampered_mldsa_sig' ||
      /ml_dsa|mldsa|cap87|cap-87|quantum|signature|panic/i.test(`${errorCode} ${errorMessage}`));

  const verdict = settled
    ? 'settled'
    : isQuantumBlock
      ? 'quantum'
      : 'policy';

  const agentId = Number(
    raw?.agentId ?? raw?.agent?.agentId ?? signing?.agentId ?? settlement?.agentId ?? fallbackAgentId ?? state.selectedAgentId,
  );
  const muxedAddress =
    raw?.muxedAddress ??
    raw?.agentMuxed ??
    signing?.muxedAddress ??
    settlement?.muxedAddress ??
    challenge?.agentMuxed ??
    state.status?.agents.find((a) => a.agentId === agentId)?.muxedAddress ??
    '';

  const amountPair = extractAmountPair(
    {
      amount: raw?.amount ?? challenge?.amount ?? settlement?.amount,
      amountXlm: raw?.amountXlm ?? challenge?.amountXlm ?? settlement?.amountXlm,
      amountStroops: raw?.amountStroops ?? challenge?.amountStroops ?? settlement?.amountStroops,
    },
    ['amount'],
  );

  const txHash =
    raw?.txHash ??
    settlement?.txHash ??
    settlement?.hash ??
    raw?.transactionHash ??
    '';

  const explorerUrl =
    raw?.explorerUrl ??
    settlement?.explorerUrl ??
    (txHash && /^[0-9a-fA-F]{64}$/.test(txHash) && state.status?.isTestnetLive
      ? `https://stellar.expert/explorer/testnet/tx/${txHash}`
      : '');

  const mode = raw?.mode ?? settlement?.mode ?? (state.status?.isTestnetLive ? 'testnet' : 'local_sim');

  return {
    id: raw?.id ?? `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
    timestamp: raw?.timestamp ?? new Date().toISOString(),
    scenario,
    title: raw?.title ?? meta.label,
    shortLabel: meta.shortLabel,
    verdict,
    settled,
    agentId,
    muxedAddress,
    amountXlm: amountPair.xlm,
    amountStroops: amountPair.stroops,
    endpoint: challenge?.endpoint ?? challenge?.resourceUrl ?? raw?.resourceUrl ?? '/api/x402/intel',
    merchant:
      challenge?.merchant ??
      challenge?.merchantAddress ??
      raw?.merchantAddress ??
      raw?.merchant ??
      settlement?.merchantAddress ??
      settlement?.merchant ??
      state.status?.merchantAddress ??
      '',
    resourceHash:
      challenge?.resourceHash ??
      signing?.resourceHash ??
      raw?.resourceHash ??
      '',
    nonce: signing?.nonce ?? raw?.nonce ?? settlement?.nonce ?? null,
    payloadBytes: signing?.payloadBytes ?? raw?.payloadBytes ?? 160,
    signatureBytes: signing?.signatureBytes ?? raw?.signatureBytes ?? 2420,
    signaturePreview:
      signing?.signaturePreview ??
      signing?.sigPreview ??
      (typeof signing?.signatureHex === 'string' ? `${signing.signatureHex.slice(0, 28)}...` : '') ??
      '',
    tampered: Boolean(signing?.tampered ?? raw?.tampered ?? scenario === 'tampered_mldsa_sig'),
    txHash,
    explorerUrl,
    ledger: settlement?.ledger ?? raw?.ledger ?? null,
    mode,
    errorCode,
    errorMessage,
    unlocked,
    steps: Array.isArray(raw?.steps) ? raw.steps : null,
    durationMs: raw?.durationMs ?? elapsedMs ?? null,
    raw,
  };
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

function renderStatus(s) {
  // Mode badge
  dom.modeBadge.classList.remove('mode-loading', 'mode-testnet', 'mode-sim', 'mode-error');
  dom.modeBadge.classList.add(s.isTestnetLive ? 'mode-testnet' : 'mode-sim');
  dom.modeBadgeText.textContent = s.modeLabel;

  // Sim mode notice
  dom.simBanner.classList.toggle('hidden', s.isTestnetLive);

  // Contract chip
  dom.contractIdDisplay.textContent = s.contractId ? truncateMiddle(s.contractId, 8, 6) : 'Not Deployed';
  dom.contractIdDisplay.title = s.contractId || 'Local simulator contract';
  dom.copyContractBtn.disabled = !s.contractId;

  if (s.contractExplorerUrl) {
    dom.contractExplorerLink.href = s.contractExplorerUrl;
    dom.contractExplorerLink.classList.remove('disabled');
  } else {
    dom.contractExplorerLink.href = '#';
    dom.contractExplorerLink.classList.add('disabled');
  }

  // KPIs
  dom.vaultBalanceValue.textContent = `${formatXlmNumber(s.balanceXlm)} XLM`;
  dom.vaultBalanceSub.textContent = `${s.balanceStroops.toLocaleString('en-US')} stroops · Shared Vault Pool`;

  dom.totalSettledValue.textContent = `${formatXlmNumber(s.totalSettledXlm)} XLM`;
  dom.totalSettledSub.textContent = `${s.totalSettledStroops.toLocaleString('en-US')} stroops settled via x402`;

  dom.txCountValue.textContent = String(s.txCount);
  dom.txCountSub.textContent = s.latestLedger
    ? `Ledger #${s.latestLedger} · CAP-87 Verified`
    : '100% CAP-87 ML-DSA-44 Verified';

  dom.cryptoSpecSub.textContent = s.cryptoSpec;

  // Footer / Protocol meta
  dom.networkMeta.textContent = s.networkLabel;
  dom.merchantMeta.textContent = s.merchantAddress ? truncateMiddle(s.merchantAddress, 8, 6) : '--';
  dom.merchantMeta.title = s.merchantAddress || '';

  // Agents
  renderAgents(s.agents);
  syncTargetSelect(s.agents);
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

function renderAgents(agents) {
  dom.agentCountPill.textContent = `${agents.length} ${agents.length === 1 ? 'Agent' : 'Agents'}`;

  if (!agents.length) {
    dom.agentsContainer.innerHTML = `<div class="skeleton-card">No registered CAP-84 agents found.</div>`;
    return;
  }

  dom.agentsContainer.innerHTML = agents
    .map((agent) => {
      const pct =
        agent.dailyLimitXlm > 0
          ? Math.min(100, Math.round((agent.spentTodayXlm / agent.dailyLimitXlm) * 1000) / 10)
          : 0;
      const barClass = pct >= 90 ? 'danger' : pct >= 65 ? 'warn' : '';
      const isSelected = agent.agentId === state.selectedAgentId;
      const isToggling = state.togglingAgentIds.has(agent.agentId);

      return `
        <article class="agent-card ${isSelected ? 'selected' : ''} ${agent.active ? '' : 'paused'}" data-agent-id="${agent.agentId}">
          <div class="agent-head">
            <div class="agent-identity" data-action="select-agent" data-agent-id="${agent.agentId}" title="Click to target this agent in the simulator">
              <span class="agent-id-badge">#${agent.agentId}</span>
              <div>
                <div class="agent-name">${escapeHtml(agent.name)}</div>
                <div class="agent-role-tag">${escapeHtml(agent.role)}</div>
              </div>
            </div>
            <span class="status-pill ${agent.active ? 'active' : 'paused'}">
              ${agent.active ? 'ACTIVE' : 'PAUSED'}
            </span>
          </div>

          <div class="agent-field">
            <div class="agent-field-head">
              <span class="field-label">CAP-84 Muxed Contract Address (W...)</span>
              <button class="icon-btn" type="button" data-action="copy" data-copy="${escapeHtml(agent.muxedAddress)}" data-label="CAP-84 W... address" title="Copy Muxed W... Address">
                <svg viewBox="0 0 16 16" fill="none"><rect x="5" y="5" width="8" height="8" rx="1.5" stroke="currentColor" stroke-width="1.3"/><path d="M3 10.5V3.5C3 2.95 3.45 2.5 4 2.5H11" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></svg>
              </button>
            </div>
            <code class="field-code muxed">${escapeHtml(agent.muxedAddress)}</code>
          </div>

          <div class="agent-field">
            <div class="agent-field-head">
              <span class="field-label">ML-DSA-44 Public Key Fingerprint (CAP-87 · 1312B)</span>
              <button class="icon-btn" type="button" data-action="copy" data-copy="${escapeHtml(agent.pqFingerprint)}" data-label="ML-DSA-44 fingerprint" title="Copy Fingerprint">
                <svg viewBox="0 0 16 16" fill="none"><rect x="5" y="5" width="8" height="8" rx="1.5" stroke="currentColor" stroke-width="1.3"/><path d="M3 10.5V3.5C3 2.95 3.45 2.5 4 2.5H11" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></svg>
              </button>
            </div>
            <code class="field-code pq">${escapeHtml(agent.pqFingerprint)}</code>
          </div>

          <div class="agent-metrics-row">
            <div class="mini-metric">
              <div class="mini-metric-label">Per-Tx Limit</div>
              <div class="mini-metric-value mono">${formatXlmNumber(agent.perTxLimitXlm)} XLM</div>
            </div>
            <div class="mini-metric">
              <div class="mini-metric-label">Daily Cap</div>
              <div class="mini-metric-value mono">${formatXlmNumber(agent.dailyLimitXlm)} XLM</div>
            </div>
            <div class="mini-metric">
              <div class="mini-metric-label">Replay Nonce</div>
              <div class="mini-metric-value mono">#${agent.nonce}</div>
            </div>
          </div>

          <div class="spend-block">
            <div class="spend-header">
              <span class="spend-label">24h Rolling Spend</span>
              <span class="spend-numbers mono">${formatXlmNumber(agent.spentTodayXlm)} / ${formatXlmNumber(agent.dailyLimitXlm)} XLM (${pct}%)</span>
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
              ${isSelected ? 'Selected Target' : 'Select for Demo'}
            </button>

            <button
              type="button"
              class="btn-circuit ${agent.active ? 'pause' : 'resume'}"
              data-action="toggle-agent"
              data-agent-id="${agent.agentId}"
              data-next-active="${agent.active ? 'false' : 'true'}"
              ${isToggling ? 'disabled' : ''}
            >
              ${
                isToggling
                  ? 'Updating...'
                  : agent.active
                    ? 'Pause Circuit Breaker'
                    : 'Resume Agent'
              }
            </button>
          </div>
        </article>
      `;
    })
    .join('');
}

function renderReceipts() {
  dom.receiptCountPill.textContent = `${state.receipts.length} ${state.receipts.length === 1 ? 'Event' : 'Events'}`;

  if (!state.receipts.length) {
    dom.receiptStream.innerHTML = `
      <div class="empty-stream">
        <div class="empty-icon" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none"><path d="M12 3L20 6.5V12.5C20 17.2 16.6 21 12 22.5C7.4 21 4 17.2 4 12.5V6.5L12 3Z" stroke="currentColor" stroke-width="1.5"/><path d="M9 12L11 14L15.5 9.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
        </div>
        <div class="empty-title">Ready for Post-Quantum Settlement</div>
        <p class="empty-sub">Click any scenario button above to inspect the live HTTP 402 challenge, 2,420-byte ML-DSA-44 signature, Soroban Protocol 30 verdict, and Stellar Expert receipt.</p>
      </div>
    `;
    return;
  }

  dom.receiptStream.innerHTML = state.receipts
    .map((r) => {
      if (r.verdict === 'info') {
        return `
          <article class="receipt-card verdict-info">
            <div class="receipt-head">
              <div class="receipt-head-left">
                <span class="verdict-pill info">CIRCUIT BREAKER</span>
                <span class="receipt-title">${escapeHtml(r.title)}</span>
              </div>
              <span class="receipt-time mono">${formatTime(r.timestamp)}</span>
            </div>
            <div class="receipt-summary">${escapeHtml(r.summary || '')}</div>
            ${
              r.txHash
                ? renderTxBar(r.txHash, r.explorerUrl, r.mode)
                : ''
            }
          </article>
        `;
      }

      const verdictPillText =
        r.verdict === 'settled'
          ? 'SETTLED · x402 UNLOCKED'
          : r.verdict === 'quantum'
            ? 'BLOCKED · CAP-87 QUANTUM GUARD'
            : 'BLOCKED · POLICY GUARD';

      const step1Text = `<code>GET ${escapeHtml(r.endpoint)}</code> -&gt; <strong>402 Payment Required</strong> · Request: <code class="mono">${formatXlmNumber(r.amountXlm)} XLM</code>${r.merchant ? ` -&gt; Merchant <code class="mono">${escapeHtml(truncateMiddle(r.merchant, 7, 5))}</code>` : ''}${r.resourceHash ? ` · SHA-256 <code class="mono">${escapeHtml(truncateMiddle(r.resourceHash, 10, 6))}</code>` : ''}`;

      const step2Text = `Agent <code class="mono">#${r.agentId}</code> (${r.muxedAddress ? `<code class="mono">${escapeHtml(truncateMiddle(r.muxedAddress, 8, 6))}</code>` : 'CAP-84'}) · Payload <code class="mono">${r.payloadBytes}B</code> · ML-DSA-44 Sig <code class="mono">${r.signatureBytes}B</code>${r.nonce !== null ? ` · Nonce <code class="mono">#${r.nonce}</code>` : ''}${r.tampered ? ' · <strong style="color:#f87171">1 BYTE FLIPPED (TAMPERED)</strong>' : ''}${r.signaturePreview ? ` · <span class="muted mono">${escapeHtml(r.signaturePreview)}</span>` : ''}`;

      const step3Text = r.settled
        ? `Soroban <code class="mono">pay_x402</code> verified CAP-87 ML-DSA-44 + policy limits &amp; transferred SAC XLM${r.ledger ? ` at Ledger <code class="mono">#${r.ledger}</code>` : ''}.`
        : `Rejected before fund transfer: <strong style="color:${r.verdict === 'quantum' ? '#f87171' : '#fbbf24'}">${escapeHtml(r.errorCode || 'ON_CHAIN_REJECTED')}</strong>${r.errorMessage ? ` — ${escapeHtml(r.errorMessage)}` : ''}`;

      const step4Html = r.settled
        ? r.unlocked
          ? `<pre class="unlocked-box">${escapeHtml(typeof r.unlocked === 'string' ? r.unlocked : JSON.stringify(r.unlocked, null, 2))}</pre>`
          : `<div class="trace-detail">HTTP 200 OK — Paid x402 intelligence resource unlocked.</div>`
        : `<div class="trace-detail"><strong style="color:#f87171">HTTP 402 Payment Denied</strong> — Vault funds untouched; nonce unchanged; zero XLM leaked.</div>`;

      return `
        <article class="receipt-card verdict-${r.verdict}">
          <div class="receipt-head">
            <div class="receipt-head-left">
              <span class="verdict-pill ${r.verdict}">${verdictPillText}</span>
              <span class="receipt-title">${escapeHtml(r.title)}</span>
            </div>
            <span class="receipt-time mono">${formatTime(r.timestamp)}${r.durationMs ? ` · ${r.durationMs}ms` : ''}</span>
          </div>

          <div class="trace-list">
            <div class="trace-row">
              <div class="trace-stage"><span class="dot dot-cyan"></span>1. HTTP 402 Challenge</div>
              <div class="trace-detail">${step1Text}</div>
            </div>
            <div class="trace-row">
              <div class="trace-stage"><span class="dot ${r.tampered ? 'dot-fail' : 'dot-cyan'}"></span>2. ML-DSA-44 Sign</div>
              <div class="trace-detail">${step2Text}</div>
            </div>
            <div class="trace-row">
              <div class="trace-stage"><span class="dot ${r.settled ? 'dot-ok' : r.verdict === 'quantum' ? 'dot-fail' : 'dot-warn'}"></span>3. Soroban Protocol 30</div>
              <div class="trace-detail">${step3Text}</div>
            </div>
            <div class="trace-row">
              <div class="trace-stage"><span class="dot ${r.settled ? 'dot-ok' : 'dot-fail'}"></span>4. x402 Response</div>
              <div class="trace-detail">${step4Html}</div>
            </div>
          </div>

          ${r.txHash ? renderTxBar(r.txHash, r.explorerUrl, r.mode) : ''}

          <details class="raw-details">
            <summary>Inspect Raw Cryptographic Receipt JSON</summary>
            <pre>${escapeHtml(JSON.stringify(r.raw, null, 2))}</pre>
          </details>
        </article>
      `;
    })
    .join('');
}

function renderTxBar(txHash, explorerUrl, mode) {
  const isSimHash = !explorerUrl || String(mode).toLowerCase().includes('sim');
  return `
    <div class="tx-link-bar">
      <span class="tx-hash-text mono">TX: ${escapeHtml(txHash)}</span>
      ${
        !isSimHash && explorerUrl
          ? `<a class="tx-explorer-cta" href="${escapeHtml(explorerUrl)}" target="_blank" rel="noopener noreferrer">
              View on Stellar Expert Testnet -&gt;
            </a>`
          : `<span class="mono" style="color:#fbbf24;font-size:11px;">LOCAL SIM RECEIPT HASH</span>`
      }
    </div>
  `;
}

// ---------------------------------------------------------------------------
// Pipeline Stepper Visual Feedback
// ---------------------------------------------------------------------------

function resetPipeline() {
  if (state.pipelineTimer) {
    clearInterval(state.pipelineTimer);
    state.pipelineTimer = null;
  }
  dom.pipeSteps.forEach((el) => el.classList.remove('is-active', 'is-done', 'is-blocked'));
}

function startPipelineAnimation() {
  resetPipeline();
  let current = 1;
  const apply = (step) => {
    dom.pipeSteps.forEach((el) => {
      const n = Number(el.dataset.step);
      el.classList.remove('is-active', 'is-done', 'is-blocked');
      if (n < step) el.classList.add('is-done');
      else if (n === step) el.classList.add('is-active');
    });
  };
  apply(1);
  state.pipelineTimer = setInterval(() => {
    current = Math.min(3, current + 1);
    apply(current);
  }, 420);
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

// ---------------------------------------------------------------------------
// API Actions
// ---------------------------------------------------------------------------

async function fetchStatus({ silent = false } = {}) {
  try {
    dom.refreshBtn.disabled = true;
    const res = await fetch('/api/status', { headers: { Accept: 'application/json' } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const normalized = normalizeStatus(data);
    state.status = normalized;

    // Hydrate initial server receipts once if local stream is empty
    if (!state.receipts.length && normalized.serverReceipts?.length) {
      state.receipts = normalized.serverReceipts.map((r) =>
        normalizeReceipt(r, r.scenario, r.agentId, r.durationMs),
      );
      renderReceipts();
    }

    renderStatus(normalized);
  } catch (err) {
    dom.modeBadge.classList.remove('mode-loading', 'mode-testnet', 'mode-sim');
    dom.modeBadge.classList.add('mode-error');
    dom.modeBadgeText.textContent = 'BACKEND OFFLINE';
    if (!silent) {
      showToast(`Failed to reach /api/status: ${err.message}`, 'err');
    }
  } finally {
    dom.refreshBtn.disabled = false;
  }
}

async function toggleAgent(agentId, nextActive) {
  if (state.togglingAgentIds.has(agentId)) return;
  state.togglingAgentIds.add(agentId);
  if (state.status) renderAgents(state.status.agents);

  try {
    const res = await fetch('/api/agent/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ agentId: Number(agentId), active: Boolean(nextActive) }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data?.error || data?.message || `HTTP ${res.status}`);
    }

    const txHash = data?.txHash ?? data?.settlement?.txHash ?? '';
    const explorerUrl =
      data?.explorerUrl ??
      (txHash && state.status?.isTestnetLive
        ? `https://stellar.expert/explorer/testnet/tx/${txHash}`
        : '');

    state.receipts.unshift({
      id: `toggle-${Date.now()}`,
      timestamp: new Date().toISOString(),
      verdict: 'info',
      title: `Agent #${agentId} ${nextActive ? 'Resumed' : 'Paused via Circuit Breaker'}`,
      summary: nextActive
        ? `On-chain policy active=true restored for Agent #${agentId}. Authorized x402 payments may proceed.`
        : `Emergency circuit breaker engaged (active=false). All x402 spend from Agent #${agentId} is immediately halted without moving vault funds.`,
      txHash,
      explorerUrl,
      mode: data?.mode ?? (state.status?.isTestnetLive ? 'testnet' : 'local_sim'),
      raw: data,
    });
    renderReceipts();
    showToast(`Agent #${agentId} ${nextActive ? 'resumed' : 'paused'}`, nextActive ? 'ok' : 'warn');
    await fetchStatus({ silent: true });
  } catch (err) {
    showToast(`Circuit-breaker update failed: ${err.message}`, 'err');
  } finally {
    state.togglingAgentIds.delete(agentId);
    if (state.status) renderAgents(state.status.agents);
  }
}

async function runScenario(scenario) {
  if (state.busyScenario) return;
  const agentId = Number(dom.targetAgentSelect.value || state.selectedAgentId || 101);
  state.busyScenario = scenario;

  dom.scenarioButtons.forEach((btn) => {
    btn.disabled = true;
    btn.classList.toggle('is-running', btn.dataset.scenario === scenario);
  });
  startPipelineAnimation();

  const startedAt = performance.now();
  try {
    const res = await fetch('/api/demo/scenario', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ scenario, agentId }),
    });
    const data = await res.json().catch(() => ({}));
    const elapsedMs = Math.round(performance.now() - startedAt);

    // Note: Guard scenarios may return HTTP 200 with { settled: false } OR HTTP 402/403 with JSON details.
    if (!res.ok && !data?.scenario && !data?.errorCode && !data?.error && !data?.rejection) {
      throw new Error(`HTTP ${res.status}`);
    }

    const receipt = normalizeReceipt(data, scenario, agentId, elapsedMs);
    finishPipeline(receipt.settled);

    state.receipts.unshift(receipt);
    renderReceipts();

    if (receipt.settled) {
      showToast(`x402 settled (${formatXlmNumber(receipt.amountXlm)} XLM) via CAP-87 ML-DSA-44`, 'ok');
    } else if (receipt.verdict === 'quantum') {
      showToast(`CAP-87 Quantum Guard blocked tampered ML-DSA-44 signature`, 'err');
    } else {
      showToast(`Policy Guard blocked request (${receipt.errorCode || 'GUARD_REJECTED'})`, 'warn');
    }

    await fetchStatus({ silent: true });
  } catch (err) {
    finishPipeline(false);
    showToast(`Scenario execution error: ${err.message}`, 'err');
  } finally {
    state.busyScenario = null;
    dom.scenarioButtons.forEach((btn) => {
      btn.disabled = false;
      btn.classList.remove('is-running');
    });
  }
}

// ---------------------------------------------------------------------------
// Event Wiring
// ---------------------------------------------------------------------------

dom.refreshBtn.addEventListener('click', () => {
  fetchStatus();
  showToast('Synced vault telemetry', 'ok');
});

dom.copyContractBtn.addEventListener('click', () => {
  if (state.status?.contractId) {
    copyText(state.status.contractId, 'Contract ID');
  }
});

dom.targetAgentSelect.addEventListener('change', (e) => {
  state.selectedAgentId = Number(e.target.value);
  if (state.status) renderAgents(state.status.agents);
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
    if (state.status) renderAgents(state.status.agents);
  } else if (action === 'toggle-agent') {
    const id = Number(btn.dataset.agentId);
    const nextActive = btn.dataset.nextActive === 'true';
    toggleAgent(id, nextActive);
  }
});

dom.scenarioButtons.forEach((btn) => {
  btn.addEventListener('click', () => {
    const scenario = btn.dataset.scenario;
    if (scenario) runScenario(scenario);
  });
});

dom.clearStreamBtn.addEventListener('click', () => {
  state.receipts = [];
  resetPipeline();
  renderReceipts();
});

// Boot
fetchStatus();
