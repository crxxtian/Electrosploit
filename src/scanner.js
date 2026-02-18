'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { walkFiles, isTextCandidate, readTextFile, sortFindings, dedupeFindings, severityScore, ensureDirSync, buildEvidenceBlock } = require('./utils');
const { createScanState, analyzeTextFile, analyzeVirtualFile, finalizeDerivedFindings } = require('./detectors');
const { analyzePackageJson } = require('./package-checks');
const { extractTextEntriesFromAsars, extractAsarToDirectory } = require('./asar');
const { createProjectIndex } = require('./project-index');
const { collectBrowserWindows, collectContextBridge, collectIpc } = require('./ast-collectors');

function countBySeverity(findings) {
  const counts = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };

  for (const finding of findings) {
    if (counts[finding.severity] !== undefined) {
      counts[finding.severity] += 1;
    } else {
      counts.INFO += 1;
    }
  }

  return counts;
}

function computeRiskScore(findings) {
  if (findings.length === 0) return 0;

  const sum = findings.reduce((acc, item) => acc + severityScore(item.severity), 0);
  const criticalCount = findings.filter((item) => item.severity === 'CRITICAL').length;
  const highCount = findings.filter((item) => item.severity === 'HIGH').length;

  let base = Math.min(100, Math.round(sum / 3));
  if (criticalCount > 0) base = Math.max(base, 90);
  if (highCount >= 3) base = Math.max(base, 85);
  return Math.min(100, base);
}

function isLikelyMinifiedBlob(text) {
  if (typeof text !== 'string') return false;
  if (text.length < 20000) return false;

  const newlineCount = (text.match(/\n/g) || []).length;
  if (newlineCount <= 3) return true;

  const averageLineLength = text.length / (newlineCount + 1);
  return averageLineLength > 1500;
}

function pushFindingWithSnippet(findings, file, text, index, base, matchLength = 1) {
  const block = buildEvidenceBlock(text, index, index + Math.max(1, matchLength));
  findings.push({
    id: base.id,
    title: base.title,
    severity: base.severity,
    confidence: base.confidence || 'firm',
    category: base.category || 'static-analysis',
    file,
    file_path: file,
    line: block.lineStart,
    column: base.column || 1,
    line_start: block.lineStart,
    line_end: block.lineEnd,
    snippet: block.snippet,
    evidence: base.evidence,
    recommendation: base.recommendation,
    references: base.references || [],
    cve: base.cve,
    cwe: base.cwe,
    tags: base.tags || [],
  });
}

function applyBrowserWindowFindings(browserWindows, fileTextMap, state, findings) {
  const riskMap = {
    nodeIntegration: {
      expected: false,
      severity: 'HIGH',
      id: 'EH_NODE_INTEGRATION',
      title: 'nodeIntegration enabled',
      recommendation: 'Set nodeIntegration to false and expose only minimal APIs via preload + contextBridge.',
    },
    contextIsolation: {
      expected: true,
      severity: 'HIGH',
      id: 'EH_CONTEXT_ISOLATION',
      title: 'contextIsolation disabled',
      recommendation: 'Set contextIsolation to true for renderer isolation.',
    },
    sandbox: {
      expected: true,
      severity: 'HIGH',
      id: 'EH_SANDBOX_DISABLED',
      title: 'renderer sandbox disabled',
      recommendation: 'Set sandbox to true where possible.',
    },
    webSecurity: {
      expected: true,
      severity: 'MEDIUM',
      id: 'EH_WEB_SECURITY_DISABLED',
      title: 'webSecurity disabled',
      recommendation: 'Keep webSecurity enabled and isolate trusted origins.',
    },
    allowRunningInsecureContent: {
      expected: false,
      severity: 'MEDIUM',
      id: 'EH_INSECURE_CONTENT',
      title: 'allowRunningInsecureContent enabled',
      recommendation: 'Disable allowRunningInsecureContent and enforce HTTPS for all resources.',
    },
  };

  for (const model of browserWindows) {
    const prefs = model.webPreferences || {};
    const text = fileTextMap.get(model.file);
    if (!text) continue;
    const callText = typeof model.start === 'number' && typeof model.end === 'number'
      ? text.slice(model.start, model.end + 1)
      : null;

    for (const [key, check] of Object.entries(riskMap)) {
      const val = prefs[key];
      if (val === null || val === undefined) continue;
      const matches = (val === true && check.expected === false) || (val === false && check.expected === true);
      if (!matches) continue;

      const valueLabel = val === true ? 'true' : 'false';
      if (key === 'nodeIntegration' && val === true) {
        state.flags.nodeIntegrationTrue = true;
        state.evidence.nodeIntegrationFiles.add(model.file);
      }
      if (key === 'contextIsolation' && val === false) {
        state.flags.contextIsolationFalse = true;
        state.evidence.contextIsolationFiles.add(model.file);
      }
      if (key === 'sandbox' && val === false) {
        state.flags.sandboxFalse = true;
      }

      let matchIndex = model.start || 0;
      if (callText) {
        const localIdx = callText.indexOf(key);
        if (localIdx >= 0) {
          matchIndex = (model.start || 0) + localIdx;
        }
      }

      pushFindingWithSnippet(findings, model.file, text, matchIndex, {
        id: check.id,
        title: check.title,
        severity: check.severity,
        confidence: 'firm',
        evidence: `${key}: ${valueLabel}`,
        recommendation: check.recommendation,
        references: ['https://www.electronjs.org/docs/latest/tutorial/security'],
        cwe: 'CWE-693',
        tags: ['browserwindow', 'webpreferences', key],
      }, key.length);
    }
  }
}

function hashFileSha256(filePath) {
  const hash = crypto.createHash('sha256');
  const buffer = fs.readFileSync(filePath);
  hash.update(buffer);
  return hash.digest('hex');
}

function parsePlistValue(plistText, key) {
  if (typeof plistText !== 'string') return null;
  const regex = new RegExp(`<key>\\s*${key}\\s*<\\/key>\\s*<string>\\s*([^<]+)\\s*<\\/string>`, 'i');
  const match = plistText.match(regex);
  return match ? match[1].trim() : null;
}

function resolveScanRoot(targetPath) {
  const absolute = path.resolve(targetPath);
  const isMacApp = process.platform === 'darwin' && absolute.endsWith('.app');

  if (!isMacApp) {
    return {
      scanRoot: absolute,
      originalTarget: absolute,
      sourceKind: 'directory',
      resolver: {},
    };
  }

  const resourcesPath = path.join(absolute, 'Contents', 'Resources');
  const appAsar = path.join(resourcesPath, 'app.asar');
  const appDir = path.join(resourcesPath, 'app');

  if (fs.existsSync(appAsar)) {
    const plistPath = path.join(absolute, 'Contents', 'Info.plist');
    const plistText = readTextFile(plistPath) || '';
    const bundleId = parsePlistValue(plistText, 'CFBundleIdentifier') || path.basename(absolute, '.app');
    const bundleVersion = parsePlistValue(plistText, 'CFBundleShortVersionString')
      || parsePlistValue(plistText, 'CFBundleVersion')
      || '0.0.0';

    const versionHash = hashFileSha256(appAsar);
    const cacheRoot = path.join(os.tmpdir(), 'electron-bounty-hunter', 'asar-cache');
    ensureDirSync(cacheRoot);
    const safeBundleId = bundleId.replace(/[^A-Za-z0-9._-]/g, '_');
    const cacheDir = path.join(cacheRoot, `${safeBundleId}-${versionHash.slice(0, 12)}`);

    if (!fs.existsSync(cacheDir) || !fs.existsSync(path.join(cacheDir, '__origin_path.txt'))) {
      fs.rmSync(cacheDir, { recursive: true, force: true });
      ensureDirSync(cacheDir);
      extractAsarToDirectory(appAsar, cacheDir);
      fs.writeFileSync(path.join(cacheDir, '__origin_path.txt'), appAsar);
    }

    return {
      scanRoot: cacheDir,
      originalTarget: absolute,
      sourceKind: 'asar-extracted',
      resolver: {
        appAsar,
        cacheDir,
        bundleId,
        bundleVersion,
        versionHash,
      },
    };
  }

  if (fs.existsSync(appDir) && fs.statSync(appDir).isDirectory()) {
    return {
      scanRoot: appDir,
      originalTarget: absolute,
      sourceKind: 'extracted-app-dir',
      resolver: {
        appDir,
      },
    };
  }

  return {
    scanRoot: absolute,
    originalTarget: absolute,
    sourceKind: 'app-bundle-root',
    resolver: {},
  };
}

function scanSource(targetDir, options = {}) {
  const resolution = resolveScanRoot(targetDir);
  const rootDir = resolution.scanRoot;
  if (!fs.existsSync(rootDir)) {
    throw new Error(`Path does not exist: ${rootDir}`);
  }

  if (!fs.statSync(rootDir).isDirectory()) {
    throw new Error('scan command expects a directory path or macOS .app bundle');
  }

  const maxFiles = Number.isFinite(options.maxFiles) ? options.maxFiles : 25000;
  const maxFileBytes = Number.isFinite(options.maxFileBytes) ? options.maxFileBytes : 2 * 1024 * 1024;
  const scanAsarSources = options.scanAsarSources !== false;
  const asarMaxEntryBytes = Number.isFinite(options.asarMaxEntryBytes) ? options.asarMaxEntryBytes : 1024 * 1024;
  const asarMaxEntries = Number.isFinite(options.asarMaxEntries) ? options.asarMaxEntries : 15000;
  const includeNodeModules = Boolean(options.includeNodeModules);
  const includeTests = Boolean(options.includeTests);
  const includeMinified = Boolean(options.includeMinified);

  const allFiles = walkFiles(rootDir, { maxFiles });
  const textFiles = allFiles.filter((filePath) => isTextCandidate(filePath));

  const findings = [];
  const state = createScanState();
  const projectIndex = createProjectIndex();
  const browserWindows = [];
  const contextBridges = [];
  const ipcHandlers = [];
  const fileTextMap = new Map();

  for (const filePath of textFiles) {
    let stats;
    try {
      stats = fs.statSync(filePath);
    } catch {
      continue;
    }

    if (stats.size > maxFileBytes) {
      continue;
    }

    const text = readTextFile(filePath);
    if (typeof text !== 'string') continue;

    const relFile = path.relative(rootDir, filePath).split(path.sep).join('/');
    fileTextMap.set(relFile, text);
    projectIndex.addFile(relFile, text, 'local');
    analyzeTextFile(filePath, rootDir, text, state, findings);
    browserWindows.push(...collectBrowserWindows(text, relFile, projectIndex));
    contextBridges.push(...collectContextBridge(text, relFile, projectIndex));
    ipcHandlers.push(...collectIpc(text, relFile, projectIndex));
  }

  let asarSourceStats = {
    enabled: scanAsarSources,
    asarCount: 0,
    scannedAsarTextEntries: 0,
    asarEntryReports: [],
    asarSourceErrors: [],
  };

  if (scanAsarSources) {
    const asarExtraction = extractTextEntriesFromAsars(rootDir, {
      maxFiles,
      maxEntryBytes: asarMaxEntryBytes,
      maxEntries: asarMaxEntries,
      includeNodeModules,
      includeTests,
    });

    asarSourceStats = {
      enabled: true,
      asarCount: asarExtraction.asarCount,
      scannedAsarTextEntries: asarExtraction.entries.length,
      asarEntryReports: asarExtraction.asarEntryReports,
      asarSourceErrors: asarExtraction.errors,
      skippedLikelyMinified: 0,
    };

    for (const entry of asarExtraction.entries) {
      if (!includeMinified && isLikelyMinifiedBlob(entry.text)) {
        asarSourceStats.skippedLikelyMinified += 1;
        continue;
      }
      fileTextMap.set(entry.virtualRelPath, entry.text);
      projectIndex.addFile(entry.virtualRelPath, entry.text, 'asar');
      analyzeVirtualFile(entry.virtualRelPath, entry.text, state, findings);
      browserWindows.push(...collectBrowserWindows(entry.text, entry.virtualRelPath, projectIndex));
      contextBridges.push(...collectContextBridge(entry.text, entry.virtualRelPath, projectIndex));
      ipcHandlers.push(...collectIpc(entry.text, entry.virtualRelPath, projectIndex));
    }

    for (const error of asarExtraction.errors) {
      findings.push({
        id: 'EH_ASAR_SOURCE_SCAN_ERROR',
        title: 'ASAR source scan failed for archive',
        severity: 'LOW',
        confidence: 'certain',
        category: 'quality',
        file: error.asarPath,
        line: 1,
        column: 1,
        evidence: error.error,
        recommendation: 'Validate archive structure and rerun deep source scan.',
        references: [],
        tags: ['asar', 'source-scan'],
      });
    }
  }

  applyBrowserWindowFindings(browserWindows, fileTextMap, state, findings);
  const packageInfo = analyzePackageJson(rootDir, findings);
  finalizeDerivedFindings(state, findings);

  for (const model of browserWindows) {
    const prefs = model.webPreferences || {};
    const insecure =
      prefs.nodeIntegration === true
      || prefs.contextIsolation === false
      || prefs.sandbox === false
      || prefs.webSecurity === false;
    const remote = Boolean(model.load && model.load.remote);

    if (remote && insecure) {
      const text = fileTextMap.get(model.file);
      if (text) {
        pushFindingWithSnippet(findings, model.file, text, model.start || 0, {
          id: 'EH_AST_BROWSERWINDOW_REMOTE_INSECURE',
          title: 'BrowserWindow loads remote content with insecure webPreferences',
          severity: 'HIGH',
          confidence: 'firm',
          category: 'attack-surface',
          evidence: JSON.stringify({
            load: model.load,
            webPreferences: model.webPreferences,
          }),
          recommendation: 'Avoid remote content in privileged windows, and enforce secure webPreferences defaults.',
          references: ['https://www.electronjs.org/docs/latest/tutorial/security'],
          cwe: 'CWE-693',
          tags: ['browserwindow', 'remote-content'],
        }, 12);
      }
    }
  }

  for (const item of ipcHandlers) {
    if (item.primitive !== 'sensitive') continue;
    const text = fileTextMap.get(item.file);
    if (text) {
      pushFindingWithSnippet(findings, item.file, text, item.start || 0, {
        id: 'EH_AST_IPC_SENSITIVE_PRIMITIVE',
        title: `IPC channel uses sensitive primitives (${item.channel})`,
        severity: 'HIGH',
        confidence: 'firm',
        category: 'attack-surface',
        evidence: `channel=${item.channel} sinks=${item.sinks.join(',')}`,
        recommendation: 'Validate sender origin and payload schema for this handler, and minimize privileged operations.',
        references: ['https://www.electronjs.org/docs/latest/tutorial/security'],
        cwe: 'CWE-20',
        tags: ['ipc', 'sensitive-primitive'],
      }, 10);
    }
  }

  const cleaned = sortFindings(dedupeFindings(findings));

  return {
    mode: 'scan',
    target: resolution.originalTarget,
    metadata: {
      sourceKind: resolution.sourceKind,
      resolvedScanRoot: rootDir,
      resolver: resolution.resolver,
      scannedFiles: allFiles.length,
      scannedTextFiles: textFiles.length,
      scannedLocalTextFiles: textFiles.length,
      maxFiles,
      maxFileBytes,
      scanAsarSources,
      includeNodeModules,
      includeTests,
      includeMinified,
      asarMaxEntryBytes,
      asarMaxEntries,
      asarSourceStats,
      electronVersion: packageInfo.electronVersion,
      projectIndex: projectIndex.snapshot(),
      astCollectors: {
        browserWindows,
        contextBridges,
        ipcHandlers,
      },
    },
    summary: {
      counts: countBySeverity(cleaned),
      riskScore: computeRiskScore(cleaned),
      findingCount: cleaned.length,
    },
    findings: cleaned,
  };
}

function formatFindingForText(index, finding) {
  const line = finding.line_start || finding.line || 1;
  const col = finding.column || 1;
  const location = `${finding.file}:${line}:${col}`;

  const refs = finding.references && finding.references.length > 0
    ? `\n  refs: ${finding.references.join(', ')}`
    : '';

  const cve = finding.cve ? `\n  cve: ${finding.cve}` : '';
  const cwe = finding.cwe ? `\n  cwe: ${finding.cwe}` : '';
  const rec = finding.recommendation ? `\n  fix: ${finding.recommendation}` : '';

  const snippetLines = finding.snippet ? finding.snippet.split('\n').slice(0, 7) : [];
  const snippetText = snippetLines.length > 0 ? `\n  snippet:\n${snippetLines.map((ln) => `    ${ln}`).join('\n')}` : '';

  return `${index}. [${finding.severity}] ${finding.id} - ${finding.title}
  at: ${location}
  evidence: ${finding.evidence}${snippetText}${cve}${cwe}${refs}${rec}`;
}

function renderTextReport(report) {
  const lines = [];

  lines.push('Electron Bounty Hunter Report');
  lines.push(`mode: ${report.mode}`);
  lines.push(`target: ${report.target}`);
  lines.push(`risk score: ${report.summary.riskScore}/100`);
  lines.push(`findings: ${report.summary.findingCount}`);

  const counts = report.summary.counts;
  lines.push(`severity: critical=${counts.CRITICAL} high=${counts.HIGH} medium=${counts.MEDIUM} low=${counts.LOW} info=${counts.INFO}`);

  if (report.metadata && Number.isFinite(report.metadata.scannedFiles)) {
    lines.push(`scanned files: ${report.metadata.scannedFiles}`);
  }

  if (report.metadata && Number.isFinite(report.metadata.scannedTextFiles)) {
    lines.push(`scanned text files: ${report.metadata.scannedTextFiles}`);
  }

  if (report.metadata && report.metadata.asarSourceStats && report.metadata.asarSourceStats.enabled) {
    const asarStats = report.metadata.asarSourceStats;
    lines.push(`asar archives: ${asarStats.asarCount}`);
    lines.push(`asar text entries scanned: ${asarStats.scannedAsarTextEntries}`);
    if (Number.isFinite(asarStats.skippedLikelyMinified) && asarStats.skippedLikelyMinified > 0) {
      lines.push(`asar entries skipped as likely-minified: ${asarStats.skippedLikelyMinified}`);
    }
    if (asarStats.asarSourceErrors.length > 0) {
      lines.push(`asar source scan errors: ${asarStats.asarSourceErrors.length}`);
    }
  }

  if (report.metadata && report.metadata.scan && report.metadata.scan.asarSourceStats) {
    const asarStats = report.metadata.scan.asarSourceStats;
    lines.push(`scan.local text files: ${report.metadata.scan.scannedTextFiles}`);
    lines.push(`scan.asar archives: ${asarStats.asarCount}`);
    lines.push(`scan.asar text entries: ${asarStats.scannedAsarTextEntries}`);
  }

  if (report.metadata && report.metadata.audit) {
    const auditAsarCount = report.metadata.audit.asarCount;
    if (Number.isFinite(auditAsarCount)) {
      lines.push(`audit.asar archives: ${auditAsarCount}`);
    }
  }

  if (report.metadata && report.metadata.electronVersion) {
    lines.push(`electron version: ${report.metadata.electronVersion}`);
  }

  lines.push('');

  if (report.findings.length === 0) {
    lines.push('No findings.');
  } else {
    report.findings.forEach((finding, idx) => {
      lines.push(formatFindingForText(idx + 1, finding));
      lines.push('');
    });
  }

  return lines.join('\n');
}

module.exports = {
  scanSource,
  renderTextReport,
};
