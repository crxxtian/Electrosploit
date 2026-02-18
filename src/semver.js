'use strict';

function parseVersion(input) {
  if (typeof input !== 'string') return null;
  const match = input.trim().match(/(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?/);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] || null,
    raw: match[0],
  };
}

function compareIdentifiers(a, b) {
  const aNum = /^\d+$/.test(a);
  const bNum = /^\d+$/.test(b);

  if (aNum && bNum) {
    const diff = Number(a) - Number(b);
    if (diff < 0) return -1;
    if (diff > 0) return 1;
    return 0;
  }

  if (aNum && !bNum) return -1;
  if (!aNum && bNum) return 1;

  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function comparePrerelease(a, b) {
  if (!a && !b) return 0;
  if (!a && b) return 1;
  if (a && !b) return -1;

  const aParts = a.split('.');
  const bParts = b.split('.');
  const maxLen = Math.max(aParts.length, bParts.length);

  for (let i = 0; i < maxLen; i += 1) {
    const av = aParts[i];
    const bv = bParts[i];
    if (av === undefined) return -1;
    if (bv === undefined) return 1;
    const cmp = compareIdentifiers(av, bv);
    if (cmp !== 0) return cmp;
  }

  return 0;
}

function compareVersions(a, b) {
  if (!a || !b) return 0;
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  return comparePrerelease(a.prerelease, b.prerelease);
}

function satisfiesComparator(version, comparator) {
  const parsed = parseVersion(comparator.version);
  if (!parsed) return false;
  const cmp = compareVersions(version, parsed);
  switch (comparator.op) {
    case '<': return cmp < 0;
    case '<=': return cmp <= 0;
    case '>': return cmp > 0;
    case '>=': return cmp >= 0;
    case '=':
    case '==':
      return cmp === 0;
    default:
      return false;
  }
}

function satisfiesAll(version, comparators) {
  return comparators.every((comp) => satisfiesComparator(version, comp));
}

function satisfiesAny(version, rangeSets) {
  return rangeSets.some((set) => satisfiesAll(version, set));
}

module.exports = {
  parseVersion,
  compareVersions,
  satisfiesAny,
};
