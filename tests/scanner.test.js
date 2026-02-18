'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { scanSource } = require('../src/scanner');

const FIXTURES = path.join(__dirname, 'fixtures');

test('scan identifies high-risk chains in vulnerable fixture', () => {
  const report = scanSource(path.join(FIXTURES, 'vuln'));

  assert.ok(report.summary.findingCount > 0);
  assert.ok(report.summary.counts.HIGH > 0 || report.summary.counts.CRITICAL > 0);

  const ids = new Set(report.findings.map((finding) => finding.id));

  assert.ok(ids.has('EH_NODE_INTEGRATION'));
  assert.ok(ids.has('EH_CONTEXT_ISOLATION'));
  assert.ok(ids.has('EH_CHAIN_REMOTE_HTTP_NODE_INTEGRATION'));
  assert.ok(report.findings.some((finding) => finding.cve === 'CVE-2025-55305'));
});

test('scan keeps clean fixture free from high/critical findings', () => {
  const report = scanSource(path.join(FIXTURES, 'clean'));
  assert.equal(report.summary.counts.CRITICAL, 0);
  assert.equal(report.summary.counts.HIGH, 0);
});

test('scan reports evidence blocks with snippets and line numbers', () => {
  const report = scanSource(path.join(FIXTURES, 'evidence'));
  const prefFinding = report.findings.find((f) => f.id === 'EH_NODE_INTEGRATION' && f.file.endsWith('main.js'));
  const popupFinding = report.findings.find((f) => f.id === 'EH_WINDOW_OPEN_MANUAL_REVIEW');

  assert.ok(prefFinding, 'expected nodeIntegration finding');
  assert.ok(popupFinding, 'expected window.open finding');

  assert.ok(Number.isFinite(prefFinding.line_start));
  assert.ok(prefFinding.snippet && prefFinding.snippet.includes('nodeIntegration'));

  assert.ok(Number.isFinite(popupFinding.line_start));
  assert.ok(popupFinding.snippet && popupFinding.snippet.includes('window.open'));
});
