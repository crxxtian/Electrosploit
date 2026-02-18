'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { parseVersion, satisfiesAny } = require('./semver');
const { ELECTRON_CVES, ELECTRON_SUPPORTED_MAJORS } = require('./cve-db');
const { REFERENCES } = require('./references');
const { DANGEROUS_CHROMIUM_SWITCHES } = require('./detectors');

function analyzePackageJson(rootDir, findings) {
  const pkgPath = path.join(rootDir, 'package.json');
  if (!fs.existsSync(pkgPath)) return { electronVersion: null };

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  } catch {
    findings.push({
      id: 'EH_PACKAGE_JSON_PARSE_ERROR',
      title: 'package.json parsing failed',
      severity: 'LOW',
      confidence: 'certain',
      category: 'quality',
      file: 'package.json',
      line: 1,
      column: 1,
      evidence: 'Invalid JSON',
      recommendation: 'Fix invalid package.json formatting to enable dependency-based security checks.',
      references: [],
      tags: ['package-json'],
    });
    return { electronVersion: null };
  }

  const depVersion = parsed.dependencies && parsed.dependencies.electron;
  const devVersion = parsed.devDependencies && parsed.devDependencies.electron;
  const rawVersion = depVersion || devVersion || null;
  const version = parseVersion(rawVersion || '');

  if (rawVersion) {
    findings.push({
      id: 'EH_ELECTRON_VERSION_FOUND',
      title: `Electron dependency found (${rawVersion})`,
      severity: 'INFO',
      confidence: 'certain',
      category: 'versioning',
      file: 'package.json',
      line: 1,
      column: 1,
      evidence: `electron: ${rawVersion}`,
      recommendation: 'Pin to a supported major and keep patch-level updates current.',
      references: [REFERENCES.electronReleaseSchedule],
      tags: ['versioning'],
    });
  }

  if (version) {
    if (!ELECTRON_SUPPORTED_MAJORS.includes(version.major)) {
      findings.push({
        id: 'EH_ELECTRON_UNSUPPORTED_MAJOR',
        title: `Electron major ${version.major} is outside currently supported majors (${ELECTRON_SUPPORTED_MAJORS.join(', ')})`,
        severity: 'HIGH',
        confidence: 'firm',
        category: 'versioning',
        file: 'package.json',
        line: 1,
        column: 1,
        evidence: `Detected ${version.raw}`,
        recommendation: `Upgrade to one of the supported majors (${ELECTRON_SUPPORTED_MAJORS.join(', ')}) and latest stable patch.`,
        references: [REFERENCES.electronReleaseSchedule],
        cwe: 'CWE-1104',
        tags: ['versioning', 'unsupported'],
      });
    }

    for (const cve of ELECTRON_CVES) {
      if (satisfiesAny(version, cve.affected)) {
        findings.push({
          id: `EH_${cve.id.replace(/-/g, '_')}`,
          title: `${cve.id} affects detected Electron version`,
          severity: cve.severity,
          confidence: 'firm',
          category: 'cve',
          file: 'package.json',
          line: 1,
          column: 1,
          evidence: `Detected ${version.raw}; affected ranges include this version`,
          recommendation: `Upgrade Electron to a fixed release (${cve.fixed}).`,
          references: [cve.source],
          cve: cve.id,
          cwe: 'CWE-1395',
          tags: ['cve', cve.tag],
        });
      }
    }
  }

  const scriptBuckets = [];
  if (parsed.scripts && typeof parsed.scripts === 'object') {
    scriptBuckets.push(parsed.scripts);
  }
  if (parsed.config && typeof parsed.config === 'object') {
    scriptBuckets.push(parsed.config);
  }

  for (const bucket of scriptBuckets) {
    for (const [key, value] of Object.entries(bucket)) {
      if (typeof value !== 'string') continue;
      const lowered = value.toLowerCase();

      for (const switchName of DANGEROUS_CHROMIUM_SWITCHES) {
        if (!lowered.includes(switchName)) continue;

        findings.push({
          id: 'EH_DANGEROUS_SCRIPT_SWITCH',
          title: `Dangerous Electron/Chromium switch in package script/config (${key})`,
          severity: 'MEDIUM',
          confidence: 'firm',
          category: 'build-config',
          file: 'package.json',
          line: 1,
          column: 1,
          evidence: `${key}: ${value}`,
          recommendation: 'Remove insecure runtime switches from scripts and production launchers.',
          references: [REFERENCES.electronSecurityChecklist],
          tags: ['package-json', 'runtime-flags'],
        });
      }

      if (value.includes('ELECTRON_DISABLE_SECURITY_WARNINGS')) {
        findings.push({
          id: 'EH_SCRIPT_DISABLES_SECURITY_WARNINGS',
          title: 'Script sets ELECTRON_DISABLE_SECURITY_WARNINGS',
          severity: 'INFO',
          confidence: 'certain',
          category: 'hardening',
          file: 'package.json',
          line: 1,
          column: 1,
          evidence: `${key}: ${value}`,
          recommendation: 'Do not suppress Electron security warnings during review and testing.',
          references: [REFERENCES.electronSecurityChecklist],
          tags: ['package-json', 'warnings'],
        });
      }
    }
  }

  return { electronVersion: version ? version.raw : null };
}

module.exports = {
  analyzePackageJson,
};
