'use strict';

const fs = require('node:fs');
const path = require('node:path');

const TEXT_EXTENSIONS = new Set([
  '.js', '.cjs', '.mjs', '.jsx', '.ts', '.tsx', '.json', '.html', '.htm', '.yaml', '.yml', '.md', '.txt', '.xml'
]);

const DEFAULT_IGNORES = new Set([
  'node_modules', '.git', '.svn', '.hg', 'dist', 'build', 'coverage', '.idea', '.vscode'
]);

function ensureDirSync(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
}

function toPosix(input) {
  return input.split(path.sep).join('/');
}

function isTextCandidate(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  return TEXT_EXTENSIONS.has(ext);
}

function walkFiles(root, options = {}) {
  const maxFiles = Number.isFinite(options.maxFiles) && options.maxFiles > 0 ? options.maxFiles : 20000;
  const followSymlinks = Boolean(options.followSymlinks);
  const ignores = new Set([...DEFAULT_IGNORES, ...(options.extraIgnores || [])]);

  const files = [];
  const stack = [path.resolve(root)];

  while (stack.length > 0) {
    const current = stack.pop();
    let entries;

    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      const fullPath = path.join(current, entry.name);

      if (entry.isDirectory()) {
        if (!ignores.has(entry.name)) {
          stack.push(fullPath);
        }
      } else if (entry.isSymbolicLink()) {
        if (!followSymlinks) continue;
        let stats;
        try {
          stats = fs.statSync(fullPath);
        } catch {
          continue;
        }
        if (stats.isDirectory()) {
          if (!ignores.has(entry.name)) {
            stack.push(fullPath);
          }
        } else if (stats.isFile()) {
          files.push(fullPath);
        }
      } else if (entry.isFile()) {
        files.push(fullPath);
      }

      if (files.length >= maxFiles) {
        return files;
      }
    }
  }

  return files;
}

function readTextFile(filePath) {
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
}

function indexToLineColumn(text, index) {
  const boundedIndex = Math.max(0, Math.min(index, text.length));
  const before = text.slice(0, boundedIndex);
  const lines = before.split('\n');
  return {
    line: lines.length,
    column: lines[lines.length - 1].length + 1,
  };
}

function lineAt(text, lineNumber) {
  const lines = text.split('\n');
  if (lineNumber < 1 || lineNumber > lines.length) return '';
  return lines[lineNumber - 1].trim();
}

function buildEvidenceBlock(text, startIndex, endIndex) {
  const safeStart = Math.max(0, Number.isFinite(startIndex) ? startIndex : 0);
  const safeEnd = Math.max(safeStart, Math.min(text.length, Number.isFinite(endIndex) ? endIndex : safeStart + 1));

  const startLc = indexToLineColumn(text, safeStart);
  const endLc = indexToLineColumn(text, safeEnd);

  const lines = text.split('\n');
  let snippetStart = Math.max(1, startLc.line - 2);
  let snippetEnd = Math.min(lines.length, Math.max(endLc.line, startLc.line) + 2);

  if (snippetEnd - snippetStart + 1 > 7) {
    snippetEnd = snippetStart + 6;
  }

  while (snippetEnd - snippetStart + 1 < 3 && snippetStart > 1) snippetStart -= 1;
  while (snippetEnd - snippetStart + 1 < 3 && snippetEnd < lines.length) snippetEnd += 1;
  if (snippetEnd - snippetStart + 1 > 7) snippetEnd = snippetStart + 6;

  const snippet = lines.slice(snippetStart - 1, snippetEnd).join('\n');

  return {
    lineStart: startLc.line,
    lineEnd: endLc.line,
    snippetStart,
    snippetEnd,
    snippet,
  };
}

function normalizeSeverity(severity) {
  const upper = String(severity || '').toUpperCase();
  if (upper === 'CRITICAL') return 'CRITICAL';
  if (upper === 'HIGH') return 'HIGH';
  if (upper === 'MEDIUM') return 'MEDIUM';
  if (upper === 'LOW') return 'LOW';
  return 'INFO';
}

function severityScore(severity) {
  switch (normalizeSeverity(severity)) {
    case 'CRITICAL': return 100;
    case 'HIGH': return 70;
    case 'MEDIUM': return 40;
    case 'LOW': return 20;
    default: return 5;
  }
}

function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const scoreDiff = severityScore(b.severity) - severityScore(a.severity);
    if (scoreDiff !== 0) return scoreDiff;

    const fileA = a.file || '';
    const fileB = b.file || '';
    if (fileA < fileB) return -1;
    if (fileA > fileB) return 1;

    return (a.line || 0) - (b.line || 0);
  });
}

function dedupeFindings(findings) {
  const seen = new Set();
  const output = [];

  for (const finding of findings) {
    const key = [
      finding.id,
      finding.file,
      finding.line,
      finding.evidence,
      finding.category,
    ].join('|');

    if (seen.has(key)) continue;
    seen.add(key);
    output.push(finding);
  }

  return output;
}

module.exports = {
  toPosix,
  isTextCandidate,
  walkFiles,
  readTextFile,
  indexToLineColumn,
  lineAt,
  severityScore,
  sortFindings,
  dedupeFindings,
  normalizeSeverity,
  ensureDirSync,
  buildEvidenceBlock,
};
