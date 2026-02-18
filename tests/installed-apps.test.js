'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { enumerateInstalledElectronApps } = require('../src/installed-apps');
const { auditInstalledApp } = require('../src/app-audit');

const FIXTURE_ROOT = path.join(__dirname, 'fixtures', 'apps');
const FIXTURE_APP = path.join(FIXTURE_ROOT, 'FakeElectron.app');

test('enumerateInstalledElectronApps finds Electron .app bundles from custom roots', () => {
  const apps = enumerateInstalledElectronApps({
    platform: 'darwin',
    roots: [FIXTURE_ROOT],
    maxDepth: 3,
  });

  assert.equal(apps.length, 1);
  assert.equal(apps[0].appPath, FIXTURE_APP);
  assert.equal(apps[0].bundleId, 'com.example.fakeelectron');
  assert.equal(apps[0].indicators.hasElectronFramework, true);
  assert.equal(apps[0].indicators.hasAppAsar, true);
});

test('auditInstalledApp flags writable packaged app tamperability signals', () => {
  const report = auditInstalledApp(FIXTURE_APP);
  const ids = new Set(report.findings.map((finding) => finding.id));

  assert.equal(ids.has('EH_APP_BUNDLE_WRITABLE'), true);
  assert.equal(ids.has('EH_EXECUTABLE_WRITABLE'), true);
  assert.equal(ids.has('EH_RESOURCES_DIR_WRITABLE'), true);
  assert.equal(ids.has('EH_EXTRACTED_APP_WRITABLE'), true);
});

