import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { StrKey } from '@stellar/stellar-sdk';
import { TESTNET_RPC_URL, fetchVaultState } from '../src/sdk/bellguard.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const DOCS_DIR = path.join(ROOT_DIR, 'docs');

const EXPECTED_CONTRACT_ID = 'CD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AWFB';
const EXPECTED_AGENT_101_MUXED =
  'WD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AAAAAAAAAAAAMWWBC';
const EXPECTED_AGENT_102_MUXED =
  'WD2SN6EVR323HZ4DM72EM57EGSQQPFQLUSJKIFR6IQ5JKEKZTX77AAAAAAAAAAAAM3HSC';

const BINARY_EXTENSIONS = new Set([
  '.jpg',
  '.jpeg',
  '.png',
  '.gif',
  '.webp',
  '.ico',
  '.woff',
  '.woff2',
  '.ttf',
  '.wasm',
]);

function collectFilesRecursive(dirPath) {
  const results = [];
  if (!fs.existsSync(dirPath)) return results;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFilesRecursive(fullPath));
    } else if (entry.isFile()) {
      results.push(fullPath);
    }
  }
  return results;
}

/**
 * 1. Validate docs/ contains zero secret keys:
 *    - Stellar Ed25519 secret seeds matching S[A-Z2-7]{55}
 *    - Uppercase SECRET tokens or secret env assignments
 *    - Private hex keys (5,120-hex-char ML-DSA-44 secret keys or 64+ hex secret/seed assignments)
 */
function verifyZeroSecretsInDocs() {
  if (!fs.existsSync(DOCS_DIR)) {
    throw new Error(`docs/ directory not found at ${DOCS_DIR}`);
  }

  const allFiles = collectFilesRecursive(DOCS_DIR);
  const findings = [];
  let scannedTextFiles = 0;

  const stellarSecretRegex = /\bS[A-Z2-7]{55}\b/g;
  const uppercaseSecretTokenRegex = /\b[A-Z0-9_]*SECRET[A-Z0-9_]*\b/g;
  const mldsaSecretHexRegex = /\b(?:0x)?[0-9a-fA-F]{5120}\b/g;
  const assignedPrivateHexRegex =
    /(?:secret|private|privkey|pq_secret|pq_seed|secretKeyHex|seedHex)[A-Za-z0-9_]*\s*[:=]\s*['"`]?(?:0x)?[0-9a-fA-F]{64,}/gi;

  for (const filePath of allFiles) {
    const relPath = path.relative(ROOT_DIR, filePath).replace(/\\/g, '/');
    const ext = path.extname(filePath).toLowerCase();

    if (/\.env/i.test(path.basename(filePath))) {
      findings.push(`${relPath}: forbidden .env file inside docs/`);
      continue;
    }

    if (BINARY_EXTENSIONS.has(ext)) continue;

    const content = fs.readFileSync(filePath, 'utf8');
    scannedTextFiles += 1;
    const isVendorBundle = relPath.startsWith('docs/vendor/');

    const stellarMatches = content.match(stellarSecretRegex) || [];
    for (const candidate of stellarMatches) {
      const validSeed = StrKey.isValidEd25519SecretSeed(candidate);
      findings.push(
        `${relPath}: matched Stellar S... secret pattern (${candidate.slice(0, 6)}... validSeed=${validSeed})`,
      );
    }

    if (!isVendorBundle) {
      const secretTokens = content.match(uppercaseSecretTokenRegex) || [];
      if (secretTokens.length > 0) {
        findings.push(
          `${relPath}: contains forbidden uppercase SECRET token (${secretTokens[0]})`,
        );
      }
    } else {
      const vendorSecretAssign = content.match(
        /\b(?:ADMIN_SECRET|RELAYER_SECRET|AGENT_101_PQ_SECRET_HEX|AGENT_102_PQ_SECRET_HEX)\s*[:=]/g,
      );
      if (vendorSecretAssign) {
        findings.push(`${relPath}: contains BellGuard secret assignment (${vendorSecretAssign[0]})`);
      }
    }

    const mldsaSkMatches = content.match(mldsaSecretHexRegex) || [];
    if (mldsaSkMatches.length > 0) {
      findings.push(`${relPath}: contains 5120-hex-char ML-DSA-44 private key material`);
    }

    const privHexMatches = content.match(assignedPrivateHexRegex) || [];
    if (privHexMatches.length > 0) {
      findings.push(
        `${relPath}: contains private hex key assignment (${privHexMatches[0].slice(0, 32)}...)`,
      );
    }
  }

  if (findings.length > 0) {
    throw new Error(`Secret scan failed in docs/:\n  - ${findings.join('\n  - ')}`);
  }

  return { totalFiles: allFiles.length, scannedTextFiles };
}

/**
 * Pure Node.js strict XML/SVG well-formedness & attribute validator.
 */
function validateWellFormedSvg(filePath, { expectedViewBox, requiredSnippets = [] }) {
  const relPath = path.relative(ROOT_DIR, filePath).replace(/\\/g, '/');
  if (!fs.existsSync(filePath)) {
    throw new Error(`Missing SVG file: ${relPath}`);
  }

  const raw = fs.readFileSync(filePath, 'utf8');
  if (!raw.trim()) {
    throw new Error(`${relPath} is empty`);
  }

  // 1. Strip XML comments first (ensuring no illegal '--' inside comment bodies)
  const withoutComments = raw.replace(/<!--([\s\S]*?)-->/g, (_, body) => {
    if (body.includes('--')) {
      throw new Error(`${relPath}: illegal '--' inside XML comment`);
    }
    return '';
  });

  // 2. Check for any unescaped ampersands in XML elements, attributes, and text nodes
  const bareAmpRegex = /&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)/g;
  const bareAmpMatch = bareAmpRegex.exec(withoutComments);
  if (bareAmpMatch) {
    const line = withoutComments.slice(0, bareAmpMatch.index).split(/\r?\n/).length;
    throw new Error(`${relPath}: unescaped '&' near non-comment line ${line}`);
  }

  // Strip optional leading XML declaration
  const xmlBody = withoutComments.replace(/^\s*<\?xml[^?]*\?>\s*/, '');

  // 3. Parse tag structure, attributes, and LIFO tag balance
  const tagStack = [];
  let rootTag = null;
  let rootAttrs = '';
  let cursor = 0;

  while (cursor < xmlBody.length) {
    const ltIdx = xmlBody.indexOf('<', cursor);
    if (ltIdx === -1) {
      const trailingText = xmlBody.slice(cursor);
      if (trailingText.includes('>')) {
        throw new Error(`${relPath}: unexpected unescaped '>' in text node`);
      }
      break;
    }

    const textSegment = xmlBody.slice(cursor, ltIdx);
    if (tagStack.length === 0 && textSegment.trim().length > 0) {
      throw new Error(`${relPath}: unexpected text outside root <svg> element`);
    }

    // Find matching '>' while respecting quoted attribute strings
    let gtIdx = -1;
    let quoteChar = null;
    for (let i = ltIdx + 1; i < xmlBody.length; i++) {
      const ch = xmlBody[i];
      if (quoteChar) {
        if (ch === '<') {
          throw new Error(`${relPath}: unescaped '<' inside attribute value`);
        }
        if (ch === quoteChar) {
          quoteChar = null;
        }
      } else if (ch === '"' || ch === "'") {
        quoteChar = ch;
      } else if (ch === '<') {
        throw new Error(`${relPath}: unexpected '<' before closing '>'`);
      } else if (ch === '>') {
        gtIdx = i;
        break;
      }
    }

    if (gtIdx === -1) {
      throw new Error(`${relPath}: unclosed XML tag starting at offset ${ltIdx}`);
    }

    const tagContent = xmlBody.slice(ltIdx + 1, gtIdx).trim();
    if (!tagContent) {
      throw new Error(`${relPath}: empty '<>' tag`);
    }

    if (tagContent.startsWith('/')) {
      const closeName = tagContent.slice(1).trim();
      if (!/^[A-Za-z_][\w:.-]*$/.test(closeName)) {
        throw new Error(`${relPath}: invalid closing tag </${closeName}>`);
      }
      const expectedOpen = tagStack.pop();
      if (expectedOpen !== closeName) {
        throw new Error(
          `${relPath}: mismatched closing tag </${closeName}> (expected </${expectedOpen || 'NONE'}>)`,
        );
      }
    } else {
      const selfClosing = tagContent.endsWith('/');
      const inner = selfClosing ? tagContent.slice(0, -1).trim() : tagContent;
      const nameMatch = inner.match(/^([A-Za-z_][\w:.-]*)([\s\S]*)$/);
      if (!nameMatch) {
        throw new Error(`${relPath}: malformed opening tag <${tagContent}>`);
      }
      const [, tagName, attrChunk] = nameMatch;

      // Validate all attributes are well-formed key="value" or key='value' pairs without duplicates
      const seenAttrs = new Set();
      let restAttrs = attrChunk.trim();
      const attrRegex = /^([A-Za-z_:][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')\s*/;
      while (restAttrs.length > 0) {
        const m = restAttrs.match(attrRegex);
        if (!m) {
          throw new Error(
            `${relPath}: malformed attribute syntax in <${tagName}> near "${restAttrs.slice(0, 40)}"`,
          );
        }
        const attrName = m[1];
        if (seenAttrs.has(attrName)) {
          throw new Error(`${relPath}: duplicate attribute "${attrName}" on <${tagName}>`);
        }
        seenAttrs.add(attrName);
        restAttrs = restAttrs.slice(m[0].length);
      }

      if (!rootTag) {
        rootTag = tagName;
        rootAttrs = attrChunk;
      }

      if (!selfClosing) {
        tagStack.push(tagName);
      }
    }

    cursor = gtIdx + 1;
  }

  if (rootTag !== 'svg') {
    throw new Error(`${relPath}: root element must be <svg>, got <${rootTag}>`);
  }
  if (tagStack.length > 0) {
    throw new Error(`${relPath}: unclosed XML tags remaining: ${tagStack.join(' > ')}`);
  }
  if (!/xmlns\s*=\s*["']http:\/\/www\.w3\.org\/2000\/svg["']/.test(rootAttrs)) {
    throw new Error(`${relPath}: missing xmlns="http://www.w3.org/2000/svg" on root <svg>`);
  }
  if (expectedViewBox) {
    const vbMatch = rootAttrs.match(/viewBox\s*=\s*["']([^"']+)["']/);
    if (!vbMatch || vbMatch[1] !== expectedViewBox) {
      throw new Error(
        `${relPath}: expected viewBox="${expectedViewBox}", got "${vbMatch ? vbMatch[1] : 'missing'}"`,
      );
    }
  }

  for (const snippet of requiredSnippets) {
    if (!raw.includes(snippet)) {
      throw new Error(`${relPath}: missing required technical content "${snippet}"`);
    }
  }

  return {
    relPath,
    bytes: Buffer.byteLength(raw, 'utf8'),
    viewBox: expectedViewBox,
  };
}

/**
 * 3. Query live Soroban Testnet RPC to verify deployed Protocol 30 BellGuardVault contract & agents.
 */
async function verifyLiveTestnetVault() {
  const state = await fetchVaultState({
    contractId: EXPECTED_CONTRACT_ID,
    rpcUrl: TESTNET_RPC_URL,
    agentIds: [101, 102],
  });

  if (state.mode !== 'testnet-live' || state.simulated !== false) {
    throw new Error(`Expected live Testnet RPC state, got mode=${state.mode}`);
  }
  if (state.contractId !== EXPECTED_CONTRACT_ID) {
    throw new Error(`Contract ID mismatch: ${state.contractId}`);
  }
  if (Number(state.protocolVersion) < 30) {
    throw new Error(`Expected Stellar Protocol >= 30, got ${state.protocolVersion}`);
  }
  if (BigInt(state.vaultBalanceStroops) <= 0n) {
    throw new Error(`Expected positive vault XLM balance, got ${state.vaultBalanceStroops} stroops`);
  }
  if (Number(state.txCount) < 1 || BigInt(state.totalSettledStroops) <= 0n) {
    throw new Error(
      `Expected at least 1 settled x402 tx on-chain, got txCount=${state.txCount}, totalSettled=${state.totalSettledStroops}`,
    );
  }

  const agent101 = state.agents.find((a) => a.agentId === 101);
  const agent102 = state.agents.find((a) => a.agentId === 102);

  if (!agent101) {
    throw new Error('Agent #101 (Research Bot) not found on live Testnet contract');
  }
  if (!agent102) {
    throw new Error('Agent #102 (Data Fetcher) not found on live Testnet contract');
  }
  if (agent101.muxedAddress !== EXPECTED_AGENT_101_MUXED) {
    throw new Error(`Agent #101 CAP-84 W... mismatch: ${agent101.muxedAddress}`);
  }
  if (agent102.muxedAddress !== EXPECTED_AGENT_102_MUXED) {
    throw new Error(`Agent #102 CAP-84 W... mismatch: ${agent102.muxedAddress}`);
  }
  if (agent101.pqPubkeyLength !== 1312 || agent102.pqPubkeyLength !== 1312) {
    throw new Error(
      `Expected 1312-byte ML-DSA-44 public keys, got #101=${agent101.pqPubkeyLength}, #102=${agent102.pqPubkeyLength}`,
    );
  }

  return { state, agent101, agent102 };
}

async function main() {
  console.log('=== BellGuard Pages, Visuals & Live Protocol 30 Verification ===\n');

  // Step 1: Secret hygiene scan across docs/
  const secretReport = verifyZeroSecretsInDocs();
  console.log(
    `[PASS] 1/3 docs/ Secret Hygiene Scan — 0 leaked keys across ${secretReport.scannedTextFiles} text files (${secretReport.totalFiles} total files)`,
  );

  // Step 2: SVG/XML well-formedness & technical accuracy check
  const archReport = validateWellFormedSvg(path.join(DOCS_DIR, 'architecture.svg'), {
    expectedViewBox: '0 0 1200 680',
    requiredSnippets: [
      'https://liaojunkainiuboyi.github.io/bellguard-stellar/',
      EXPECTED_CONTRACT_ID,
      'ml_dsa_44_verify',
      'CAP-84',
      'CAP-87',
    ],
  });
  const flowReport = validateWellFormedSvg(path.join(DOCS_DIR, 'x402-flow.svg'), {
    expectedViewBox: '0 0 1200 540',
    requiredSnippets: [
      '[0..32]',
      '[32..64]',
      '[64..96]',
      '[96..104]',
      '[104..120]',
      '[120..128]',
      '[128..160]',
      'ExceedsPerTxLimit',
      'MerchantNotAllowed',
      'AgentPaused',
      'ml_dsa_44_verify',
    ],
  });
  console.log(
    `[PASS] 2/3 Well-Formed XML/SVG Check — ${archReport.relPath} (${archReport.bytes} B, ${archReport.viewBox}) & ${flowReport.relPath} (${flowReport.bytes} B, ${flowReport.viewBox})`,
  );

  // Step 3: Live Stellar Testnet Protocol 30 RPC contract verification
  const { state, agent101, agent102 } = await verifyLiveTestnetVault();
  console.log(
    `[PASS] 3/3 Live Soroban Testnet RPC Check (${TESTNET_RPC_URL}):\n` +
      `       Contract : ${state.contractId}\n` +
      `       Protocol : v${state.protocolVersion} · Latest Ledger #${state.latestLedger}\n` +
      `       Treasury : ${state.vaultBalanceXlm} XLM · Total Settled: ${state.totalSettledXlm} XLM (${state.txCount} tx)\n` +
      `       Agent101 : ${agent101.muxedAddress} (PK=${agent101.pqPubkeyLength}B, nonce=${agent101.nonce}, active=${agent101.active})\n` +
      `       Agent102 : ${agent102.muxedAddress} (PK=${agent102.pqPubkeyLength}B, nonce=${agent102.nonce}, active=${agent102.active})`,
  );

  console.log('\nALL BELLGUARD PAGES & LIVE PROTOCOL 30 VERIFICATION CHECKS PASSED.');
}

main().catch((err) => {
  console.error(`\n[FAIL] Verification failed: ${err?.message || err}`);
  process.exit(1);
});
