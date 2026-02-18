'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { walkFiles, toPosix, ensureDirSync } = require('./utils');

const ASAR_BLOCK_SIZE = 4 * 1024 * 1024;
const ASAR_TEXT_EXTENSIONS = new Set([
  '.js', '.cjs', '.mjs', '.jsx', '.ts', '.tsx', '.json', '.html', '.htm', '.yaml', '.yml',
]);

function sha256Hex(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function parseAsar(buffer) {
  if (buffer.length < 16) {
    throw new Error('ASAR is too small to contain a valid header');
  }

  const sizePayload = buffer.readUInt32LE(0);
  const headerSize = buffer.readUInt32LE(4);

  if (sizePayload !== 4) {
    throw new Error(`Invalid ASAR size payload: ${sizePayload} (expected 4)`);
  }

  const headerPickleStart = 8;
  const jsonLen = buffer.readUInt32LE(headerPickleStart + 4);
  const jsonStart = headerPickleStart + 8;
  const jsonEnd = jsonStart + jsonLen;

  if (jsonEnd > buffer.length) {
    throw new Error('ASAR header JSON extends past file size');
  }

  const jsonString = buffer.slice(jsonStart, jsonEnd).toString('utf8');
  let header;
  try {
    header = JSON.parse(jsonString);
  } catch (error) {
    throw new Error(`Failed to parse ASAR JSON header: ${error.message}`);
  }

  return {
    header,
    dataOffset: 8 + headerSize,
    headerSize,
  };
}

function collectEntries(filesObject, prefix = '', output = []) {
  if (!filesObject || typeof filesObject !== 'object') return output;

  for (const [name, meta] of Object.entries(filesObject)) {
    const relPath = prefix ? `${prefix}/${name}` : name;

    if (meta && typeof meta === 'object' && meta.files && typeof meta.files === 'object') {
      output.push({
        path: relPath,
        isDirectory: true,
      });
      collectEntries(meta.files, relPath, output);
      continue;
    }

    if (meta && typeof meta === 'object' && meta.link) {
      output.push({
        path: relPath,
        isDirectory: false,
        isLink: true,
        link: meta.link,
      });
      continue;
    }

    const offset = meta && meta.offset !== undefined ? Number(meta.offset) : 0;
    const size = meta && meta.size !== undefined ? Number(meta.size) : 0;

    output.push({
      path: relPath,
      isDirectory: false,
      offset,
      size,
      executable: Boolean(meta && meta.executable),
      unpacked: Boolean(meta && meta.unpacked),
      integrity: meta && typeof meta.integrity === 'object' ? meta.integrity : null,
    });
  }

  return output;
}

function verifyEntryIntegrity(asarBuffer, dataOffset, entry) {
  const result = {
    hasIntegrity: false,
    hashMatches: false,
    blockMatches: false,
    offsetError: false,
    reason: null,
  };

  if (entry.isDirectory || entry.isLink || entry.unpacked) {
    return result;
  }

  const fileStart = dataOffset + entry.offset;
  const fileEnd = fileStart + entry.size;

  if (!Number.isFinite(fileStart) || !Number.isFinite(fileEnd) || fileStart < 0 || fileEnd > asarBuffer.length) {
    result.offsetError = true;
    result.reason = 'offset/size out of range';
    return result;
  }

  const fileData = asarBuffer.slice(fileStart, fileEnd);
  const integrity = entry.integrity;

  if (!integrity || !integrity.hash || !Array.isArray(integrity.blocks)) {
    result.reason = 'missing integrity metadata';
    return result;
  }

  result.hasIntegrity = true;

  const computedHash = sha256Hex(fileData);
  result.hashMatches = computedHash === String(integrity.hash).toLowerCase();

  const expectedBlocks = integrity.blocks.map((v) => String(v).toLowerCase());
  const computedBlocks = [];

  if (entry.size === 0) {
    computedBlocks.push(sha256Hex(Buffer.alloc(0)));
  } else {
    for (let offset = 0; offset < entry.size; offset += ASAR_BLOCK_SIZE) {
      const blockEnd = Math.min(entry.size, offset + ASAR_BLOCK_SIZE);
      const block = fileData.slice(offset, blockEnd);
      computedBlocks.push(sha256Hex(block));
    }
  }

  result.blockMatches = (
    expectedBlocks.length === computedBlocks.length
    && expectedBlocks.every((value, index) => value === computedBlocks[index])
  );

  if (!result.hashMatches || !result.blockMatches) {
    result.reason = 'hash or block mismatch';
  }

  return result;
}

function isWritable(targetPath) {
  try {
    fs.accessSync(targetPath, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

function analyzeAsarFile(asarPath) {
  const buffer = fs.readFileSync(asarPath);
  const { header, dataOffset } = parseAsar(buffer);

  if (!header || typeof header !== 'object' || !header.files || typeof header.files !== 'object') {
    throw new Error('ASAR JSON header has no files object');
  }

  const entries = collectEntries(header.files);
  const fileEntries = entries.filter((entry) => !entry.isDirectory && !entry.isLink && !entry.unpacked);

  const stats = {
    totalEntries: entries.length,
    totalFiles: fileEntries.length,
    filesWithIntegrity: 0,
    missingIntegrity: 0,
    hashMismatches: 0,
    blockMismatches: 0,
    offsetErrors: 0,
  };

  for (const entry of fileEntries) {
    const verdict = verifyEntryIntegrity(buffer, dataOffset, entry);

    if (verdict.offsetError) {
      stats.offsetErrors += 1;
      continue;
    }

    if (!verdict.hasIntegrity) {
      stats.missingIntegrity += 1;
      continue;
    }

    stats.filesWithIntegrity += 1;

    if (!verdict.hashMatches) {
      stats.hashMismatches += 1;
    }

    if (!verdict.blockMatches) {
      stats.blockMismatches += 1;
    }
  }

  const valid = (
    stats.totalFiles > 0
    && stats.missingIntegrity === 0
    && stats.hashMismatches === 0
    && stats.blockMismatches === 0
    && stats.offsetErrors === 0
  );

  return {
    asarPath,
    writable: isWritable(asarPath),
    valid,
    stats,
  };
}

function findAsarFiles(rootDir, maxFiles = 50000) {
  const allFiles = walkFiles(rootDir, { maxFiles });
  return allFiles.filter((item) => path.extname(item).toLowerCase() === '.asar');
}

function analyzeAsarsInDirectory(rootDir) {
  const asarFiles = findAsarFiles(rootDir);
  const reports = [];
  const errors = [];

  for (const asarPath of asarFiles) {
    try {
      reports.push(analyzeAsarFile(asarPath));
    } catch (error) {
      errors.push({ asarPath: toPosix(path.relative(rootDir, asarPath)), error: error.message });
    }
  }

  return {
    asarCount: asarFiles.length,
    reports,
    errors,
  };
}

function maybeText(buffer) {
  if (buffer.length === 0) return true;

  let zeroCount = 0;
  const sampleLength = Math.min(buffer.length, 4096);
  for (let i = 0; i < sampleLength; i += 1) {
    if (buffer[i] === 0) zeroCount += 1;
  }

  return zeroCount < 4;
}

function shouldReadEntryAsText(entryPath, extensionFilter) {
  const ext = path.extname(entryPath).toLowerCase();
  return extensionFilter.has(ext);
}

function readTextEntriesFromAsar(asarPath, options = {}) {
  const maxEntryBytes = Number.isFinite(options.maxEntryBytes) ? options.maxEntryBytes : 1024 * 1024;
  const maxEntries = Number.isFinite(options.maxEntries) ? options.maxEntries : 15000;
  const includeNodeModules = Boolean(options.includeNodeModules);
  const includeTests = Boolean(options.includeTests);
  const extensionFilter = options.extensions instanceof Set && options.extensions.size > 0
    ? options.extensions
    : ASAR_TEXT_EXTENSIONS;

  const buffer = fs.readFileSync(asarPath);
  const { header, dataOffset } = parseAsar(buffer);

  if (!header || typeof header !== 'object' || !header.files || typeof header.files !== 'object') {
    throw new Error('ASAR JSON header has no files object');
  }

  const entries = collectEntries(header.files);
  const output = [];
  let considered = 0;
  let skippedLarge = 0;
  let skippedBinary = 0;
  let skippedNonTextExt = 0;
  let skippedRangeErrors = 0;
  let skippedExcludedPaths = 0;

  for (const entry of entries) {
    if (output.length >= maxEntries) break;
    if (entry.isDirectory || entry.isLink || entry.unpacked) continue;

    considered += 1;

    const normalizedEntryPath = entry.path.replace(/\\/g, '/');
    if (!includeNodeModules && (normalizedEntryPath.startsWith('node_modules/') || normalizedEntryPath.includes('/node_modules/'))) {
      skippedExcludedPaths += 1;
      continue;
    }

    if (!includeTests && (
      normalizedEntryPath.startsWith('test/')
      || normalizedEntryPath.startsWith('tests/')
      || normalizedEntryPath.includes('/test/')
      || normalizedEntryPath.includes('/tests/')
      || normalizedEntryPath.startsWith('e2e/')
      || normalizedEntryPath.includes('/e2e/')
      || normalizedEntryPath.endsWith('.test.js')
      || normalizedEntryPath.endsWith('.spec.js')
      || normalizedEntryPath.endsWith('.test.ts')
      || normalizedEntryPath.endsWith('.spec.ts')
    )) {
      skippedExcludedPaths += 1;
      continue;
    }

    if (!shouldReadEntryAsText(entry.path, extensionFilter)) {
      skippedNonTextExt += 1;
      continue;
    }

    if (!Number.isFinite(entry.size) || entry.size < 0 || entry.size > maxEntryBytes) {
      skippedLarge += 1;
      continue;
    }

    const start = dataOffset + entry.offset;
    const end = start + entry.size;
    if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || end > buffer.length || start > end) {
      skippedRangeErrors += 1;
      continue;
    }

    const payload = buffer.slice(start, end);
    if (!maybeText(payload)) {
      skippedBinary += 1;
      continue;
    }

    output.push({
      asarPath,
      entryPath: entry.path,
      virtualPath: `${asarPath}::${entry.path}`,
      size: entry.size,
      text: payload.toString('utf8'),
    });
  }

  return {
    asarPath,
    entries: output,
    stats: {
      consideredEntries: considered,
      extractedTextEntries: output.length,
      skippedLarge,
      skippedBinary,
      skippedNonTextExt,
      skippedRangeErrors,
      skippedExcludedPaths,
    },
  };
}

function extractTextEntriesFromAsars(rootDir, options = {}) {
  const asarFiles = findAsarFiles(rootDir, options.maxFiles);
  const asarEntryReports = [];
  const entries = [];
  const errors = [];

  for (const asarPath of asarFiles) {
    try {
      const report = readTextEntriesFromAsar(asarPath, options);
      asarEntryReports.push({
        asarPath: toPosix(path.relative(rootDir, asarPath)),
        ...report.stats,
      });
      for (const item of report.entries) {
        entries.push({
          ...item,
          asarRelPath: toPosix(path.relative(rootDir, asarPath)),
          virtualRelPath: `${toPosix(path.relative(rootDir, asarPath))}::${item.entryPath}`,
        });
      }
    } catch (error) {
      errors.push({
        asarPath: toPosix(path.relative(rootDir, asarPath)),
        error: error.message,
      });
    }
  }

  return {
    asarCount: asarFiles.length,
    entries,
    asarEntryReports,
    errors,
  };
}

function extractAsarToDirectory(asarPath, outputDir) {
  const buffer = fs.readFileSync(asarPath);
  const { header, dataOffset } = parseAsar(buffer);

  if (!header || typeof header !== 'object' || !header.files || typeof header.files !== 'object') {
    throw new Error('ASAR JSON header has no files object');
  }

  const entries = collectEntries(header.files);

  for (const entry of entries) {
    if (entry.isDirectory) {
      const dirPath = path.join(outputDir, entry.path);
      const normalized = path.normalize(dirPath);
      if (!normalized.startsWith(path.normalize(outputDir))) continue;
      ensureDirSync(normalized);
      continue;
    }

    if (entry.isLink || entry.unpacked) {
      continue;
    }

    const targetPath = path.join(outputDir, entry.path);
    const normalized = path.normalize(targetPath);
    if (!normalized.startsWith(path.normalize(outputDir))) continue;

    const targetDir = path.dirname(normalized);
    ensureDirSync(targetDir);

    const start = dataOffset + entry.offset;
    const end = start + entry.size;
    if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || end > buffer.length || start > end) {
      continue;
    }

    const fileData = buffer.slice(start, end);
    fs.writeFileSync(normalized, fileData);
  }
}

module.exports = {
  analyzeAsarFile,
  analyzeAsarsInDirectory,
  extractTextEntriesFromAsars,
  findAsarFiles,
  extractAsarToDirectory,
};
