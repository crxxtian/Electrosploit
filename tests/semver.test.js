'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseVersion, compareVersions, satisfiesAny } = require('../src/semver');

test('parseVersion handles prerelease', () => {
  const version = parseVersion('36.0.0-alpha.1');
  assert.equal(version.major, 36);
  assert.equal(version.minor, 0);
  assert.equal(version.patch, 0);
  assert.equal(version.prerelease, 'alpha.1');
});

test('compareVersions respects prerelease ordering', () => {
  const alpha = parseVersion('38.0.0-alpha.1');
  const beta = parseVersion('38.0.0-beta.1');
  const stable = parseVersion('38.0.0');

  assert.equal(compareVersions(alpha, beta) < 0, true);
  assert.equal(compareVersions(beta, stable) < 0, true);
});

test('satisfiesAny checks range sets', () => {
  const version = parseVersion('30.0.4');
  const ranges = [
    [{ op: '>=', version: '30.0.0-alpha.1' }, { op: '<', version: '30.0.5' }],
    [{ op: '>=', version: '31.0.0-alpha.1' }, { op: '<', version: '31.0.0-beta.1' }],
  ];

  assert.equal(satisfiesAny(version, ranges), true);
});
