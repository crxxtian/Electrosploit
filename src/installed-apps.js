'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { toPosix } = require('./utils');
const { auditInstalledApp } = require('./app-audit');
const { severityScore } = require('./utils');

function safeExists(targetPath) {
  try {
    return fs.existsSync(targetPath);
  } catch {
    return false;
  }
}

function extractBundleIdentifierFromPlist(plistPath) {
  try {
    const text = fs.readFileSync(plistPath, 'utf8');
    const match = text.match(/<key>\s*CFBundleIdentifier\s*<\/key>\s*<string>\s*([^<]+)\s*<\/string>/i);
    return match ? match[1].trim() : null;
  } catch {
    return null;
  }
}

function classifyMacApp(appPath) {
  const appName = path.basename(appPath, '.app');
  const executablePath = path.join(appPath, 'Contents', 'MacOS', appName);
  const resourcesPath = path.join(appPath, 'Contents', 'Resources');
  const frameworksPath = path.join(appPath, 'Contents', 'Frameworks', 'Electron Framework.framework');
  const appAsarPath = path.join(resourcesPath, 'app.asar');
  const extractedAppPath = path.join(resourcesPath, 'app');
  const plistPath = path.join(appPath, 'Contents', 'Info.plist');

  const hasElectronFramework = safeExists(frameworksPath);
  const hasAppAsar = safeExists(appAsarPath);
  const hasExtractedApp = safeExists(extractedAppPath);
  const looksElectron = hasElectronFramework || hasAppAsar || hasExtractedApp;

  if (!looksElectron) return null;

  return {
    appPath: path.resolve(appPath),
    executablePath: safeExists(executablePath) ? executablePath : null,
    bundleId: extractBundleIdentifierFromPlist(plistPath),
    platform: 'darwin',
    indicators: {
      hasElectronFramework,
      hasAppAsar,
      hasExtractedApp,
    },
  };
}

function enumerateMacApps(roots, maxDepth) {
  const output = [];
  const visited = new Set();
  const stack = roots
    .filter((root) => typeof root === 'string' && root.trim() !== '')
    .map((root) => ({ dir: path.resolve(root), depth: 0 }));

  while (stack.length > 0) {
    const current = stack.pop();
    if (visited.has(current.dir)) continue;
    visited.add(current.dir);

    let entries;
    try {
      entries = fs.readdirSync(current.dir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      if (entry.name.startsWith('.')) continue;

      const full = path.join(current.dir, entry.name);
      if (entry.name.endsWith('.app')) {
        const app = classifyMacApp(full);
        if (app) output.push(app);
        continue;
      }

      if (current.depth >= maxDepth) continue;
      stack.push({ dir: full, depth: current.depth + 1 });
    }
  }

  return output;
}

function defaultRootsForPlatform(platform = process.platform, homeDir = os.homedir()) {
  if (platform === 'darwin') {
    return ['/Applications', path.join(homeDir, 'Applications')];
  }
  if (platform === 'win32') {
    const roots = [];
    if (process.env.ProgramFiles) roots.push(process.env.ProgramFiles);
    if (process.env['ProgramFiles(x86)']) roots.push(process.env['ProgramFiles(x86)']);
    if (process.env.LOCALAPPDATA) roots.push(process.env.LOCALAPPDATA);
    return roots;
  }
  return ['/opt', '/usr/lib', '/usr/local/lib'];
}

function enumerateInstalledElectronApps(options = {}) {
  const platform = options.platform || process.platform;
  const roots = Array.isArray(options.roots) && options.roots.length > 0
    ? options.roots
    : defaultRootsForPlatform(platform, options.homeDir);
  const maxDepth = Number.isFinite(options.maxDepth) ? options.maxDepth : 5;

  if (platform === 'darwin') {
    return enumerateMacApps(roots, maxDepth).sort((a, b) => a.appPath.localeCompare(b.appPath));
  }

  return [];
}

function countBySeverity(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const finding of findings) {
    if (counts[finding.severity] !== undefined) counts[finding.severity] += 1;
  }
  return counts;
}

function scoreFindings(findings) {
  if (findings.length === 0) return 0;
  return Math.min(100, Math.round(findings.reduce((acc, f) => acc + severityScore(f.severity), 0) / 3));
}

function auditInstalledApps(options = {}) {
  const apps = enumerateInstalledElectronApps(options);
  const reports = [];

  for (const app of apps) {
    const report = auditInstalledApp(app.appPath, {
      threatModel: options.threatModel || 'desktop-user',
    });
    const counts = countBySeverity(report.findings || []);
    const riskScore = scoreFindings(report.findings || []);
    const vulnerable = counts.CRITICAL > 0 || counts.HIGH > 0;

    reports.push({
      app: {
        appPath: toPosix(app.appPath),
        executablePath: app.executablePath ? toPosix(app.executablePath) : null,
        bundleId: app.bundleId,
        indicators: app.indicators,
      },
      summary: {
        riskScore,
        findingCount: (report.findings || []).length,
        counts,
        vulnerable,
      },
      findings: report.findings || [],
      metadata: report.metadata || {},
    });
  }

  const vulnerableApps = reports.filter((item) => item.summary.vulnerable).length;

  return {
    mode: 'audit-installed',
    metadata: {
      platform: options.platform || process.platform,
      roots: (Array.isArray(options.roots) ? options.roots : defaultRootsForPlatform(options.platform || process.platform, options.homeDir))
        .map((item) => toPosix(path.resolve(item))),
      scannedApps: reports.length,
      vulnerableApps,
    },
    apps: reports,
  };
}

module.exports = {
  enumerateInstalledElectronApps,
  auditInstalledApps,
};
