'use strict';

const { indexToLineColumn } = require('./utils');

function buildLineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function offsetToLineColumn(lineStarts, offset) {
  if (!Array.isArray(lineStarts) || lineStarts.length === 0) {
    return { line: 1, column: 1 };
  }

  let lo = 0;
  let hi = lineStarts.length - 1;
  let best = 0;

  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    if (lineStarts[mid] <= offset) {
      best = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }

  return {
    line: best + 1,
    column: Math.max(1, (offset - lineStarts[best]) + 1),
  };
}

function createProjectIndex() {
  const entries = new Map();

  function addFile(file, text, sourceType) {
    if (typeof file !== 'string' || typeof text !== 'string') return;
    const lineStarts = buildLineStarts(text);
    entries.set(file, {
      file,
      sourceType: sourceType || 'local',
      size: text.length,
      lineStarts,
      lineCount: lineStarts.length,
    });
  }

  function toLineColumn(file, offset, fallbackText) {
    const entry = entries.get(file);
    if (!entry) {
      if (typeof fallbackText === 'string') return indexToLineColumn(fallbackText, offset);
      return { line: 1, column: 1 };
    }
    return offsetToLineColumn(entry.lineStarts, offset);
  }

  function snapshot(maxFiles = 5000) {
    const files = [];
    for (const entry of entries.values()) {
      files.push({
        file: entry.file,
        sourceType: entry.sourceType,
        size: entry.size,
        lineCount: entry.lineCount,
      });
      if (files.length >= maxFiles) break;
    }

    return {
      fileCount: entries.size,
      files,
    };
  }

  return {
    addFile,
    toLineColumn,
    snapshot,
  };
}

module.exports = {
  createProjectIndex,
};

