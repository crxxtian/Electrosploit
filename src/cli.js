#!/usr/bin/env node
'use strict';

const path = require('node:path');
const { scanSource, renderTextReport } = require('./scanner');
const { auditInstalledApp } = require('./app-audit');
const { probeDebugPort, cdpInventory } = require('./probe-debug');
const { enumerateInstalledElectronApps, auditInstalledApps } = require('./installed-apps');
const { sortFindings, dedupeFindings, severityScore } = require('./utils');

const COLOR = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  cyan: '\x1b[36m',
  gray: '\x1b[90m',
  green: '\x1b[32m',
};

const BOUNTY_NOISE_IDS = new Set([
  'EH_APP_BUNDLE_WRITABLE',
  'EH_EXECUTABLE_WRITABLE',
  'EH_RESOURCES_DIR_WRITABLE',
  'EH_ASAR_WRITABLE',
  'EH_ASAR_INTEGRITY_OK',
  'EH_FUSE_SYMBOLS_PRESENT',
  'EH_CONTEXT_BRIDGE_EXPOSED',
  'EH_PRELOAD_PRESENT',
  'EH_ELECTRON_VERSION_FOUND',
  'EH_SECURITY_WARNINGS_DISABLED',
  'EH_SCRIPT_DISABLES_SECURITY_WARNINGS',
  'EH_AUDIT_NO_FINDINGS',
]);

const BOUNTY_KEEP_IDS = new Set([
  'EH_ASAR_INTEGRITY_MISMATCH',
  'EH_ASAR_MISSING_INTEGRITY',
  'EH_DANGEROUS_DYNAMIC_EXEC',
  'EH_IPC_MISSING_SENDER_VALIDATION',
  'EH_CONTEXT_BRIDGE_DANGEROUS_API',
  'EH_HTTP_LOADURL',
  'EH_DEBUG_PORT_EXPOSURE',
  'EH_CHAIN_REMOTE_HTTP_NODE_INTEGRATION',
  'EH_CHAIN_IPC_SENDER_VALIDATION',
  'EH_CHAIN_FUSE_TRIPLE',
  'EH_CHAIN_CONTEXT_BRIDGE_ISOLATION',
  'EH_RUNTIME_DEBUG_ENDPOINT',
  'EH_WINDOW_OPEN_MANUAL_REVIEW',
]);

function usage() {
  return `
Electron Bounty Hunter

Usage:
  ehunter hunt [path] [--format text|json] [--profile bounty|hardening] [--threat-model desktop-user|shared-multiuser|enterprise-lockdown] [--probe-debug] [--cdp-inventory] [--timeout-ms N] [--deep] [scan options]
  ehunter scan <path> [--format text|json] [--max-files N] [--max-file-bytes N] [--no-asar-source] [--asar-max-entry-bytes N] [--asar-max-entries N] [--include-node-modules] [--include-tests] [--include-minified]
  ehunter audit-app <path> [--format text|json]
  ehunter list-apps [--format text|json] [--max-depth N] [--roots path1,path2,...]
  ehunter audit-installed [--format text|json] [--max-depth N] [--roots path1,path2,...]
  ehunter verify <app-or-exe-path> [--port N] [--timeout-ms N] [--format text|json]
  ehunter probe-debug <app-or-exe-path> [--port N] [--timeout-ms N] [--format text|json]
  ehunter full <path> [--format text|json] [--cdp-inventory] [--max-files N] [--max-file-bytes N] [--no-asar-source] [--asar-max-entry-bytes N] [--asar-max-entries N] [--include-node-modules] [--include-tests] [--include-minified]

Notes:
  - hunt: one-command mode. With path => static+package(+optional runtime verify), without path => installed-app fleet audit.
  - hunt defaults to quick triage limits for speed; pass --deep for full-depth source scan.
  - scan: static source/unpacked app checks (Electronegativity-style + CVE-aware version checks)
  - audit-app: ASAR integrity + binary/fuse heuristics (ElectronVulnScanner-style)
  - list-apps: enumerate locally installed Electron apps (electroniz3r-style inventory)
  - audit-installed: enumerate + audit each installed Electron app (fleet mode)
  - verify: electroniz3r-style debug endpoint verification alias
  - probe-debug: runtime debugger endpoint probe (electroniz3r-style)
  - cdp-inventory: collect runtime CDP target URLs + exposed globals (__electronApi/electron/require/process)
  - profile default is bounty (filters non-exploitable hardening noise)
`;
}

function getFlag(argv, name, fallback = null) {
  const idx = argv.indexOf(name);
  if (idx === -1) return fallback;
  if (idx + 1 >= argv.length) return fallback;
  return argv[idx + 1];
}

function hasFlag(argv, name) {
  return argv.includes(name);
}

function toNumber(value, fallback) {
  if (value === null || value === undefined || value === '') {
    return fallback;
  }
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function withColor(enabled, code, text) {
  if (!enabled) return text;
  return `${code}${text}${COLOR.reset}`;
}

function colorizeTextOutput(text, enabled) {
  if (!enabled) return text;
  const lines = text.split('\n');
  return lines.map((line) => {
    if (line.startsWith('Electron Bounty Hunter Report')) return withColor(true, `${COLOR.bold}${COLOR.cyan}`, line);
    if (line.startsWith('mode:')) return withColor(true, COLOR.blue, line);
    if (line.includes('[CRITICAL]')) return line.replace('[CRITICAL]', withColor(true, `${COLOR.bold}${COLOR.red}`, '[CRITICAL]'));
    if (line.includes('[HIGH]')) return line.replace('[HIGH]', withColor(true, COLOR.red, '[HIGH]'));
    if (line.includes('[MEDIUM]')) return line.replace('[MEDIUM]', withColor(true, COLOR.yellow, '[MEDIUM]'));
    if (line.includes('[LOW]')) return line.replace('[LOW]', withColor(true, COLOR.blue, '[LOW]'));
    if (line.includes('[INFO]')) return line.replace('[INFO]', withColor(true, COLOR.gray, '[INFO]'));
    if (line.startsWith('result: VULNERABLE')) return withColor(true, `${COLOR.bold}${COLOR.red}`, line);
    if (line.startsWith('result: NOT DETECTED')) return withColor(true, COLOR.green, line);
    return line;
  }).join('\n');
}

function shouldKeepFindingForProfile(finding, profile) {
  if (profile === 'hardening') return true;

  if (finding.category === 'cve' || finding.category === 'attack-chain') return true;
  if (BOUNTY_KEEP_IDS.has(finding.id)) return true;
  if ((finding.severity === 'HIGH' || finding.severity === 'CRITICAL') && !BOUNTY_NOISE_IDS.has(finding.id)) return true;

  return false;
}

function summarizeFindings(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const item of findings) {
    if (counts[item.severity] !== undefined) counts[item.severity] += 1;
  }
  const riskScore = Math.min(100, Math.round(findings.reduce((acc, item) => acc + severityScore(item.severity), 0) / 3));
  return { counts, riskScore, findingCount: findings.length };
}

function applyProfileToReport(report, profile) {
  const filteredFindings = (report.findings || []).filter((finding) => shouldKeepFindingForProfile(finding, profile));
  const summary = summarizeFindings(filteredFindings);

  return {
    ...report,
    metadata: {
      ...(report.metadata || {}),
      profile,
    },
    summary: {
      ...(report.summary || {}),
      ...summary,
    },
    findings: sortFindings(dedupeFindings(filteredFindings)),
  };
}

function textAuditReport(report) {
  const findings = sortFindings(dedupeFindings(report.findings));
  const score = Math.min(100, Math.round(findings.reduce((acc, item) => acc + severityScore(item.severity), 0) / 3));

  const lines = [];
  lines.push('Electron Bounty Hunter Report');
  lines.push('mode: audit-app');
  lines.push(`target: ${report.target}`);
  lines.push(`risk score: ${score}/100`);
  lines.push(`findings: ${findings.length}`);
  lines.push('');

  findings.forEach((finding, i) => {
    lines.push(`${i + 1}. [${finding.severity}] ${finding.id} - ${finding.title}`);
    lines.push(`  at: ${finding.file}:${finding.line}:${finding.column}`);
    lines.push(`  evidence: ${finding.evidence}`);
    if (finding.cve) lines.push(`  cve: ${finding.cve}`);
    if (finding.references && finding.references.length > 0) {
      lines.push(`  refs: ${finding.references.join(', ')}`);
    }
    if (finding.recommendation) {
      lines.push(`  fix: ${finding.recommendation}`);
    }
    lines.push('');
  });

  return lines.join('\n');
}

function textProbeReport(report) {
  const lines = [];
  lines.push('Electron Bounty Hunter Report');
  lines.push('mode: probe-debug');
  lines.push(`target: ${report.executable}`);
  lines.push(`status: ${report.status}`);
  lines.push(`port: ${report.port}`);
  lines.push(`result: ${report.vulnerable ? 'VULNERABLE' : 'NOT DETECTED'}`);
  lines.push(`details: ${report.reason}`);

  if (report.references) {
    lines.push(`refs: ${report.references.join(', ')}`);
  }

  if (report.debuggerInfo) {
    lines.push('debugger endpoint response observed: yes');
  }

  if (Array.isArray(report.debug_targets) && report.debug_targets.length > 0) {
    lines.push(`debug targets: ${report.debug_targets.length}`);
    report.debug_targets.slice(0, 5).forEach((t, idx) => {
      lines.push(`  ${idx + 1}. type=${t.type || '(unknown)'} title=${t.title || '(empty)'} url=${t.url || '(empty)'} ws=${t.webSocketDebuggerUrl ? 'yes' : 'no'}`);
    });
    if (report.debug_targets.length > 5) {
      lines.push(`  ... and ${report.debug_targets.length - 5} more`);
    }
  }

  return lines.join('\n');
}

function combineReports(scanReport, auditReport) {
  const scanFindings = scanReport.findings || [];
  const auditFindings = auditReport.findings || [];

  const allFindings = sortFindings(dedupeFindings([...scanFindings, ...auditFindings]));
  const riskScore = Math.min(100, Math.round(allFindings.reduce((acc, item) => acc + severityScore(item.severity), 0) / 3));

  const counts = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };

  for (const finding of allFindings) {
    if (counts[finding.severity] !== undefined) counts[finding.severity] += 1;
  }

  return {
    mode: 'full',
    target: scanReport.target,
    metadata: {
      scan: scanReport.metadata,
      audit: auditReport.metadata,
      scannedFiles: scanReport.metadata ? scanReport.metadata.scannedFiles : undefined,
      scannedTextFiles: scanReport.metadata ? scanReport.metadata.scannedTextFiles : undefined,
      asarSourceStats: scanReport.metadata ? scanReport.metadata.asarSourceStats : undefined,
      asarCount: auditReport.metadata ? auditReport.metadata.asarCount : undefined,
      electronVersion: scanReport.metadata ? scanReport.metadata.electronVersion : undefined,
    },
    summary: {
      riskScore,
      findingCount: allFindings.length,
      counts,
    },
    findings: allFindings,
  };
}

function parseScanOptions(argv) {
  return {
    maxFiles: toNumber(getFlag(argv, '--max-files'), 25000),
    maxFileBytes: toNumber(getFlag(argv, '--max-file-bytes'), 2 * 1024 * 1024),
    scanAsarSources: !hasFlag(argv, '--no-asar-source'),
    asarMaxEntryBytes: toNumber(getFlag(argv, '--asar-max-entry-bytes'), 1024 * 1024),
    asarMaxEntries: toNumber(getFlag(argv, '--asar-max-entries'), 15000),
    includeNodeModules: hasFlag(argv, '--include-node-modules'),
    includeTests: hasFlag(argv, '--include-tests'),
    includeMinified: hasFlag(argv, '--include-minified'),
  };
}

function parseHuntScanOptions(argv) {
  const options = parseScanOptions(argv);
  const deep = hasFlag(argv, '--deep');
  if (deep) return options;

  return {
    ...options,
    maxFiles: Math.min(options.maxFiles, 12000),
    maxFileBytes: Math.min(options.maxFileBytes, 512 * 1024),
    asarMaxEntryBytes: Math.min(options.asarMaxEntryBytes, 256 * 1024),
    asarMaxEntries: Math.min(options.asarMaxEntries, 4000),
    includeMinified: false,
  };
}

function parseListOptions(argv) {
  const rootsRaw = getFlag(argv, '--roots');
  const roots = rootsRaw
    ? rootsRaw.split(',').map((item) => item.trim()).filter(Boolean)
    : undefined;

  return {
    maxDepth: toNumber(getFlag(argv, '--max-depth'), 5),
    roots,
    threatModel: getFlag(argv, '--threat-model', 'desktop-user'),
  };
}

function parseCommonOptions(argv) {
  const profile = getFlag(argv, '--profile', 'bounty');
  const threatModel = getFlag(argv, '--threat-model', 'desktop-user');
  const useColor = !hasFlag(argv, '--no-color');
  return { profile, threatModel, useColor };
}

function textListAppsReport(apps) {
  const lines = [];
  lines.push('Electron Bounty Hunter Report');
  lines.push('mode: list-apps');
  lines.push(`apps: ${apps.length}`);
  lines.push('');

  if (apps.length === 0) {
    lines.push('No Electron apps discovered for this platform/roots.');
    return lines.join('\n');
  }

  apps.forEach((app, index) => {
    lines.push(`${index + 1}. ${app.appPath}`);
    if (app.bundleId) lines.push(`  bundle id: ${app.bundleId}`);
    if (app.executablePath) lines.push(`  executable: ${app.executablePath}`);
    lines.push(`  indicators: framework=${Boolean(app.indicators && app.indicators.hasElectronFramework)} appAsar=${Boolean(app.indicators && app.indicators.hasAppAsar)} extractedApp=${Boolean(app.indicators && app.indicators.hasExtractedApp)}`);
    lines.push('');
  });

  return lines.join('\n');
}

function textAuditInstalledReport(report) {
  const lines = [];
  lines.push('Electron Bounty Hunter Report');
  lines.push('mode: audit-installed');
  lines.push(`platform: ${report.metadata.platform}`);
  lines.push(`apps scanned: ${report.metadata.scannedApps}`);
  lines.push(`apps with high/critical findings: ${report.metadata.vulnerableApps}`);
  lines.push('');

  if (!report.apps || report.apps.length === 0) {
    lines.push('No Electron apps discovered for this platform/roots.');
    return lines.join('\n');
  }

  report.apps.forEach((item, index) => {
    lines.push(`${index + 1}. ${item.app.appPath}`);
    lines.push(`  risk score: ${item.summary.riskScore}/100`);
    lines.push(`  findings: ${item.summary.findingCount}`);
    lines.push(`  severity: critical=${item.summary.counts.CRITICAL} high=${item.summary.counts.HIGH} medium=${item.summary.counts.MEDIUM} low=${item.summary.counts.LOW} info=${item.summary.counts.INFO}`);
    lines.push(`  vulnerable: ${item.summary.vulnerable ? 'yes' : 'no'}`);
    lines.push('');
  });

  return lines.join('\n');
}

async function main() {
  const argv = process.argv.slice(2);

  if (argv.length === 0 || hasFlag(argv, '--help') || hasFlag(argv, '-h')) {
    process.stdout.write(usage());
    process.exit(0);
  }

  const command = argv[0];
  const format = (getFlag(argv, '--format', 'text') || 'text').toLowerCase();
  const common = parseCommonOptions(argv);

  if (command === 'scan') {
    const target = argv[1] ? path.resolve(argv[1]) : null;
    if (!target) throw new Error('Missing <path> argument');
    const report = applyProfileToReport(scanSource(target, parseScanOptions(argv)), common.profile);
    if (format === 'json') {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write(`${colorizeTextOutput(renderTextReport(report), common.useColor)}\n`);
    }
    return;
  }

  if (command === 'audit-app') {
    const target = argv[1] ? path.resolve(argv[1]) : null;
    if (!target) throw new Error('Missing <path> argument');
    const report = applyProfileToReport(auditInstalledApp(target, {
      threatModel: common.threatModel,
    }), common.profile);
    if (format === 'json') {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write(`${colorizeTextOutput(textAuditReport(report), common.useColor)}\n`);
    }
    return;
  }

  if (command === 'list-apps') {
    const options = parseListOptions(argv);
    const apps = enumerateInstalledElectronApps(options);
    if (format === 'json') {
      process.stdout.write(`${JSON.stringify({ mode: 'list-apps', apps, options }, null, 2)}\n`);
    } else {
      process.stdout.write(`${colorizeTextOutput(textListAppsReport(apps), common.useColor)}\n`);
    }
    return;
  }

  if (command === 'audit-installed') {
    const report = auditInstalledApps(parseListOptions(argv));
    const filtered = {
      ...report,
      apps: report.apps.map((item) => {
        const findings = item.findings.filter((f) => shouldKeepFindingForProfile(f, common.profile));
        const summary = summarizeFindings(findings);
        return {
          ...item,
          findings,
          summary: {
            ...item.summary,
            ...summary,
            vulnerable: summary.counts.CRITICAL > 0 || summary.counts.HIGH > 0,
          },
        };
      }),
    };
    filtered.metadata.vulnerableApps = filtered.apps.filter((item) => item.summary.vulnerable).length;
    if (format === 'json') {
      process.stdout.write(`${JSON.stringify(filtered, null, 2)}\n`);
    } else {
      process.stdout.write(`${colorizeTextOutput(textAuditInstalledReport(filtered), common.useColor)}\n`);
    }
    return;
  }

  if (command === 'probe-debug' || command === 'verify') {
    const target = argv[1] ? path.resolve(argv[1]) : null;
    if (!target) throw new Error('Missing <path> argument');
    const port = toNumber(getFlag(argv, '--port'), 13337);
    const timeoutMs = toNumber(getFlag(argv, '--timeout-ms'), 10000);

    const report = await probeDebugPort(target, { port, timeoutMs });
    if (format === 'json') {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write(`${colorizeTextOutput(textProbeReport(report), common.useColor)}\n`);
    }
    process.exit(report.vulnerable ? 2 : 0);
  }

  if (command === 'full') {
    const target = argv[1] ? path.resolve(argv[1]) : null;
    if (!target) throw new Error('Missing <path> argument');
    const scanReport = scanSource(target, parseScanOptions(argv));
    const auditReport = auditInstalledApp(target, { threatModel: common.threatModel });
    const combined = combineReports(scanReport, auditReport);

    if (hasFlag(argv, '--cdp-inventory')) {
      const port = toNumber(getFlag(argv, '--port'), 13337);
      const timeoutMs = toNumber(getFlag(argv, '--timeout-ms'), 10000);
      const inv = await cdpInventory(target, { port, timeoutMs });
      combined.metadata.cdpInventory = inv;

      if (Array.isArray(inv.targets)) {
        for (const targetInfo of inv.targets) {
          const globals = targetInfo.globals || {};
          const exposed = Object.entries(globals).filter(([, value]) => value).map(([name]) => name);
          if (exposed.length === 0) continue;
          combined.findings.push({
            id: 'EH_RUNTIME_CDP_GLOBAL_EXPOSURE',
            title: 'Runtime target exposes Electron/Node globals',
            severity: exposed.includes('require') || exposed.includes('process') ? 'HIGH' : 'MEDIUM',
            confidence: 'firm',
            category: 'runtime',
            file: '(runtime)',
            line: 1,
            column: 1,
            evidence: `targetUrl=${targetInfo.url || '(empty)'} globals=${exposed.join(',')}`,
            recommendation: 'Ensure untrusted renderer contexts cannot access Node/Electron globals directly.',
            references: ['https://www.electronjs.org/docs/latest/tutorial/security'],
            cwe: 'CWE-284',
            tags: ['runtime', 'cdp', 'globals'],
            runtime_evidence: {
              target: targetInfo,
            },
          });
        }
      }
    } else {
      combined.metadata.cdpInventory = { attempted: false };
    }

    const filteredCombined = applyProfileToReport(combined, common.profile);

    if (format === 'json') {
      process.stdout.write(`${JSON.stringify(filteredCombined, null, 2)}\n`);
    } else {
      process.stdout.write(`${colorizeTextOutput(renderTextReport(filteredCombined), common.useColor)}\n`);
    }
    return;
  }

  if (command === 'hunt') {
    const target = argv[1] ? path.resolve(argv[1]) : null;
    const shouldProbe = hasFlag(argv, '--probe-debug');
    const shouldInventory = hasFlag(argv, '--cdp-inventory');

    if (!target) {
      const report = auditInstalledApps(parseListOptions(argv));
      const filtered = {
        ...report,
        apps: report.apps.map((item) => {
          const findings = item.findings.filter((f) => shouldKeepFindingForProfile(f, common.profile));
          const summary = summarizeFindings(findings);
          return {
            ...item,
            findings,
            summary: {
              ...item.summary,
              ...summary,
              vulnerable: summary.counts.CRITICAL > 0 || summary.counts.HIGH > 0,
            },
          };
        }),
      };
      filtered.metadata.vulnerableApps = filtered.apps.filter((item) => item.summary.vulnerable).length;

      if (format === 'json') {
        process.stdout.write(`${JSON.stringify(filtered, null, 2)}\n`);
      } else {
        process.stdout.write(`${colorizeTextOutput(textAuditInstalledReport(filtered), common.useColor)}\n`);
      }
      return;
    }

    const scanReport = scanSource(target, parseHuntScanOptions(argv));
    const auditReport = auditInstalledApp(target, { threatModel: common.threatModel });
    const combined = combineReports(scanReport, auditReport);

    if (shouldProbe) {
      const port = toNumber(getFlag(argv, '--port'), 13337);
      const timeoutMs = toNumber(getFlag(argv, '--timeout-ms'), 10000);
      const probeReport = await probeDebugPort(target, { port, timeoutMs });
      if (probeReport.vulnerable) {
        combined.findings.push({
          id: 'EH_RUNTIME_DEBUG_ENDPOINT',
          title: 'Runtime debug endpoint reachable when launched with --inspect',
          severity: 'HIGH',
          confidence: 'firm',
          category: 'runtime',
          file: '(runtime)',
          line: 1,
          column: 1,
          evidence: probeReport.reason,
          recommendation: 'Ensure production launch paths cannot enable debug endpoints.',
          references: probeReport.references || [],
          cwe: 'CWE-489',
          tags: ['runtime', 'debug-port'],
        });
      }
      combined.metadata.probeDebug = {
        attempted: true,
        status: probeReport.status,
        vulnerable: probeReport.vulnerable,
        reason: probeReport.reason,
        port: probeReport.port,
      };
    } else {
      combined.metadata.probeDebug = { attempted: false };
    }

    if (shouldInventory) {
      const port = toNumber(getFlag(argv, '--port'), 13337);
      const timeoutMs = toNumber(getFlag(argv, '--timeout-ms'), 10000);
      const inv = await cdpInventory(target, { port, timeoutMs });
      combined.metadata.cdpInventory = inv;

      if (Array.isArray(inv.targets)) {
        for (const targetInfo of inv.targets) {
          const globals = targetInfo.globals || {};
          const exposed = Object.entries(globals).filter(([, value]) => value).map(([name]) => name);
          if (exposed.length === 0) continue;
          combined.findings.push({
            id: 'EH_RUNTIME_CDP_GLOBAL_EXPOSURE',
            title: 'Runtime target exposes Electron/Node globals',
            severity: exposed.includes('require') || exposed.includes('process') ? 'HIGH' : 'MEDIUM',
            confidence: 'firm',
            category: 'runtime',
            file: '(runtime)',
            line: 1,
            column: 1,
            evidence: `targetUrl=${targetInfo.url || '(empty)'} globals=${exposed.join(',')}`,
            recommendation: 'Ensure untrusted renderer contexts cannot access Node/Electron globals directly.',
            references: ['https://www.electronjs.org/docs/latest/tutorial/security'],
            cwe: 'CWE-284',
            tags: ['runtime', 'cdp', 'globals'],
            runtime_evidence: {
              target: targetInfo,
            },
          });
        }
      }
    } else {
      combined.metadata.cdpInventory = { attempted: false };
    }

    const filteredCombined = applyProfileToReport(combined, common.profile);

    if (format === 'json') {
      process.stdout.write(`${JSON.stringify(filteredCombined, null, 2)}\n`);
    } else {
      process.stdout.write(`${colorizeTextOutput(renderTextReport(filteredCombined), common.useColor)}\n`);
    }
    return;
  }

  throw new Error(`Unknown command: ${command}`);
}

main().catch((error) => {
  process.stderr.write(`Error: ${error.message}\n`);
  process.stderr.write(usage());
  process.exit(1);
});
