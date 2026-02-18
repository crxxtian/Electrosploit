'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { analyzeAsarsInDirectory } = require('./asar');
const { toPosix } = require('./utils');
const { REFERENCES } = require('./references');

const MALDEV_FUSE_SYMBOLS = {
  IsCookieEncryptionEnabled: '?IsCookieEncryptionEnabled@fuses@electron@@YA_NXZ',
  IsEmbeddedAsarIntegrityValidationEnabled: '?IsEmbeddedAsarIntegrityValidationEnabled@fuses@electron@@YA_NXZ',
  IsGrantFileProtocolExtraPrivilegesEnabled: '?IsGrantFileProtocolExtraPrivilegesEnabled@fuses@electron@@YA_NXZ',
  IsLoadBrowserProcessSpecificV8SnapshotEnabled: '?IsLoadBrowserProcessSpecificV8SnapshotEnabled@fuses@electron@@YA_NXZ',
  IsNodeCliInspectEnabled: '?IsNodeCliInspectEnabled@fuses@electron@@YA_NXZ',
  IsNodeOptionsEnabled: '?IsNodeOptionsEnabled@fuses@electron@@YA_NXZ',
  IsOnlyLoadAppFromAsarEnabled: '?IsOnlyLoadAppFromAsarEnabled@fuses@electron@@YA_NXZ',
  IsRunAsNodeEnabled: '?IsRunAsNodeEnabled@fuses@electron@@YA_NXZ',
};

function pathWritable(targetPath) {
  try {
    fs.accessSync(targetPath, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

function listExecutables(rootDir, maxDepth = 4) {
  const output = [];

  function walk(current, depth) {
    if (depth > maxDepth) return;

    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue;
        walk(full, depth + 1);
        continue;
      }

      if (!entry.isFile()) continue;
      if (process.platform === 'win32') {
        if (entry.name.toLowerCase().endsWith('.exe')) {
          output.push(full);
        }
      } else {
        if (entry.name.endsWith('.app')) continue;

        try {
          const mode = fs.statSync(full).mode;
          if ((mode & 0o111) !== 0) {
            output.push(full);
          }
        } catch {
          continue;
        }
      }
    }
  }

  walk(rootDir, 0);
  return output;
}

function deriveMacAppExecutable(appPath) {
  const appName = path.basename(appPath, '.app');
  const candidate = path.join(appPath, 'Contents', 'MacOS', appName);
  return fs.existsSync(candidate) ? candidate : null;
}

function detectFuseSymbols(binaryPath) {
  let buffer;
  try {
    buffer = fs.readFileSync(binaryPath);
  } catch {
    return null;
  }

  const found = {};
  let foundAny = false;

  for (const [fuse, mangled] of Object.entries(MALDEV_FUSE_SYMBOLS)) {
    const present = buffer.includes(Buffer.from(mangled, 'ascii'));
    found[fuse] = present;
    if (present) foundAny = true;
  }

  return {
    binaryPath,
    foundAny,
    found,
  };
}

function addAuditFinding(findings, finding) {
  findings.push({
    confidence: 'firm',
    category: 'app-audit',
    line: 1,
    column: 1,
    references: [],
    tags: [],
    ...finding,
  });
}

function getWriteExposure(targetPath, threatModel = 'desktop-user') {
  let stats;
  try {
    stats = fs.statSync(targetPath);
  } catch {
    return null;
  }

  const mode = stats.mode & 0o777;
  const ownerWritable = (mode & 0o200) !== 0;
  const groupWritable = (mode & 0o020) !== 0;
  const otherWritable = (mode & 0o002) !== 0;
  const currentUid = typeof process.getuid === 'function' ? process.getuid() : null;
  const ownerIsCurrentUser = currentUid !== null && stats.uid === currentUid;
  const ownerIsRoot = stats.uid === 0;
  const currentUserCanWrite = pathWritable(targetPath);

  if (otherWritable) {
    return { severity: 'CRITICAL', model: 'world-writable', mode };
  }

  if (groupWritable) {
    const severity = threatModel === 'shared-multiuser' || threatModel === 'enterprise-lockdown'
      ? 'CRITICAL'
      : 'HIGH';
    return { severity, model: 'group-writable', mode };
  }

  if (ownerWritable && ownerIsCurrentUser) {
    let severity = 'INFO';
    if (threatModel === 'shared-multiuser') severity = 'MEDIUM';
    if (threatModel === 'enterprise-lockdown') severity = 'HIGH';
    return { severity, model: 'owner-writable-current-user', mode };
  }

  if (ownerWritable && !ownerIsRoot) {
    let severity = 'MEDIUM';
    if (threatModel === 'shared-multiuser') severity = 'HIGH';
    if (threatModel === 'enterprise-lockdown') severity = 'CRITICAL';
    return { severity, model: 'owner-writable-nonroot', mode };
  }

  if (currentUserCanWrite) {
    const severity = threatModel === 'enterprise-lockdown' ? 'HIGH' : 'MEDIUM';
    return { severity, model: 'acl-or-special-writable', mode };
  }

  return null;
}

function auditInstalledApp(targetPath, options = {}) {
  const threatModel = typeof options.threatModel === 'string' ? options.threatModel : 'desktop-user';
  const absolute = path.resolve(targetPath);
  if (!fs.existsSync(absolute)) {
    throw new Error(`Path does not exist: ${absolute}`);
  }

  const findings = [];
  let executables = [];
  const isAppBundle = absolute.endsWith('.app');

  if (absolute.endsWith('.app') && process.platform === 'darwin') {
    const derived = deriveMacAppExecutable(absolute);
    if (derived) executables.push(derived);
  }

  if (executables.length === 0) {
    const stat = fs.statSync(absolute);
    if (stat.isFile()) {
      executables.push(absolute);
    } else {
      executables = listExecutables(absolute);
    }
  }

  const bundleWriteExposure = getWriteExposure(absolute, threatModel);
  if (bundleWriteExposure) {
    addAuditFinding(findings, {
      id: 'EH_APP_BUNDLE_WRITABLE',
      title: 'Application bundle/directory has writable filesystem exposure',
      severity: bundleWriteExposure.severity,
      file: toPosix(path.basename(absolute)),
      evidence: `${absolute} (mode=${bundleWriteExposure.mode.toString(8)}, model=${bundleWriteExposure.model})`,
      recommendation: 'Install applications in admin-owned locations and prevent user-writable production binaries.',
      references: [REFERENCES.electronFuses],
      cwe: 'CWE-732',
      tags: ['tamper-risk', 'filesystem'],
    });
  }

  const fuseReports = [];
  for (const exe of executables) {
    const exeWriteExposure = getWriteExposure(exe, threatModel);
    if (exeWriteExposure) {
      addAuditFinding(findings, {
        id: 'EH_EXECUTABLE_WRITABLE',
        title: 'Electron executable has writable filesystem exposure',
        severity: exeWriteExposure.severity,
        file: toPosix(path.relative(absolute, exe)) || path.basename(exe),
        evidence: `${exe} (mode=${exeWriteExposure.mode.toString(8)}, model=${exeWriteExposure.model})`,
        recommendation: 'Harden file permissions so app executables are not user-writable.',
        references: [REFERENCES.electronFuses],
        cwe: 'CWE-732',
        tags: ['tamper-risk', 'filesystem'],
      });
    }

    const report = detectFuseSymbols(exe);
    if (!report) continue;
    fuseReports.push(report);

    if (report.foundAny) {
      addAuditFinding(findings, {
        id: 'EH_FUSE_SYMBOLS_PRESENT',
        title: 'Electron fuse symbols found in binary (Electron app likely confirmed)',
        severity: 'INFO',
        file: toPosix(path.relative(absolute, exe)) || path.basename(exe),
        evidence: Object.entries(report.found)
          .filter(([, present]) => present)
          .map(([name]) => name)
          .join(', '),
        recommendation: 'Use a fuse-reading step in release CI to verify secure fuse values in final packaged binaries.',
        references: [REFERENCES.electronFuses],
        tags: ['fuses', 'binary-audit'],
      });
    }
  }

  const asarAudit = fs.statSync(absolute).isDirectory()
    ? analyzeAsarsInDirectory(absolute)
    : { asarCount: 0, reports: [], errors: [] };

  if (isAppBundle && process.platform === 'darwin') {
    const resourcesPath = path.join(absolute, 'Contents', 'Resources');
    const resourcesWriteExposure = fs.existsSync(resourcesPath) ? getWriteExposure(resourcesPath, threatModel) : null;
    if (resourcesWriteExposure) {
      addAuditFinding(findings, {
        id: 'EH_RESOURCES_DIR_WRITABLE',
        title: 'Contents/Resources has writable filesystem exposure',
        severity: resourcesWriteExposure.severity,
        file: toPosix(path.relative(absolute, resourcesPath)),
        evidence: `${resourcesPath} (mode=${resourcesWriteExposure.mode.toString(8)}, model=${resourcesWriteExposure.model})`,
        recommendation: 'Protect Resources directory permissions to reduce app tampering risk.',
        references: [REFERENCES.cve202446992],
        cwe: 'CWE-732',
        tags: ['tamper-risk', 'filesystem'],
      });
    }
  }

  const extractedCandidates = [
    path.join(absolute, 'resources', 'app'),
    path.join(absolute, 'Contents', 'Resources', 'app'),
  ];

  for (const extractedPath of extractedCandidates) {
    const extractedWriteExposure = fs.existsSync(extractedPath) ? getWriteExposure(extractedPath, threatModel) : null;
    if (!extractedWriteExposure) continue;
    addAuditFinding(findings, {
      id: 'EH_EXTRACTED_APP_WRITABLE',
      title: 'Extracted app source directory has writable filesystem exposure',
      severity: extractedWriteExposure.severity,
      file: toPosix(path.relative(absolute, extractedPath)),
      evidence: `${extractedPath} (mode=${extractedWriteExposure.mode.toString(8)}, model=${extractedWriteExposure.model})`,
      recommendation: 'Treat writable extracted app sources as tamper risk; enforce code signing and integrity checks.',
      references: [REFERENCES.cve202446992],
      cwe: 'CWE-494',
      tags: ['asar', 'tamper-risk'],
    });
  }

  for (const report of asarAudit.reports) {
    const relAsar = toPosix(path.relative(absolute, report.asarPath));
    const hasMissing = report.stats.missingIntegrity > 0;
    const hasMismatch = report.stats.hashMismatches > 0 || report.stats.blockMismatches > 0 || report.stats.offsetErrors > 0;

    const asarWriteExposure = getWriteExposure(report.asarPath, threatModel);
    if (asarWriteExposure) {
      addAuditFinding(findings, {
        id: 'EH_ASAR_WRITABLE',
        title: 'ASAR archive has writable filesystem exposure',
        severity: asarWriteExposure.severity,
        file: relAsar,
        evidence: `${report.asarPath} (mode=${asarWriteExposure.mode.toString(8)}, model=${asarWriteExposure.model})`,
        recommendation: 'Restrict write permissions and enforce integrity checks for packaged ASAR archives.',
        references: [REFERENCES.cve202446992, REFERENCES.cve202555305],
        cwe: 'CWE-732',
        tags: ['asar', 'tamper-risk'],
      });
    }

    if (hasMismatch) {
      addAuditFinding(findings, {
        id: 'EH_ASAR_INTEGRITY_MISMATCH',
        title: 'ASAR integrity metadata does not match file content',
        severity: 'CRITICAL',
        file: relAsar,
        evidence: JSON.stringify(report.stats),
        recommendation: 'Rebuild ASAR archive and enable robust integrity validation in packaged app.',
        references: [REFERENCES.cve202446992, REFERENCES.cve202555305],
        cwe: 'CWE-353',
        tags: ['asar', 'integrity'],
      });
      continue;
    }

    if (hasMissing) {
      addAuditFinding(findings, {
        id: 'EH_ASAR_MISSING_INTEGRITY',
        title: 'ASAR entries missing integrity hashes/blocks',
        severity: report.writable ? 'CRITICAL' : 'HIGH',
        file: relAsar,
        evidence: JSON.stringify(report.stats),
        recommendation: 'Package ASAR with integrity metadata and enforce IsEmbeddedAsarIntegrityValidation fuse.',
        references: [REFERENCES.cve202446992, REFERENCES.cve202555305],
        cwe: 'CWE-353',
        tags: ['asar', 'integrity'],
      });
      continue;
    }

    addAuditFinding(findings, {
      id: 'EH_ASAR_INTEGRITY_OK',
      title: 'ASAR integrity verification passed',
      severity: 'INFO',
      file: relAsar,
      evidence: JSON.stringify(report.stats),
      recommendation: 'Keep integrity verification and fuse hardening checks in release pipeline.',
      references: [REFERENCES.electronFuses],
      tags: ['asar', 'integrity'],
    });
  }

  for (const error of asarAudit.errors) {
    addAuditFinding(findings, {
      id: 'EH_ASAR_PARSE_ERROR',
      title: 'Failed to parse/verify ASAR archive',
      severity: 'MEDIUM',
      file: error.asarPath,
      evidence: error.error,
      recommendation: 'Validate ASAR format and confirm archive is not corrupted or custom-packed.',
      references: [],
      tags: ['asar', 'parsing'],
    });
  }

  if (findings.length === 0) {
    addAuditFinding(findings, {
      id: 'EH_AUDIT_NO_FINDINGS',
      title: 'No app-audit findings generated',
      severity: 'INFO',
      file: '(audit)',
      evidence: 'No ASAR/fuse indicators found',
      recommendation: 'If this is expected to be an Electron app, run scan mode on source/unpacked files for deeper checks.',
      references: [],
      tags: ['audit'],
    });
  }

  return {
    target: absolute,
    findings,
    metadata: {
      threatModel,
      executables: executables.map((exe) => toPosix(path.relative(absolute, exe) || path.basename(exe))),
      fuseReports,
      asarCount: asarAudit.asarCount,
      asarErrors: asarAudit.errors.length,
    },
  };
}

module.exports = {
  auditInstalledApp,
};
