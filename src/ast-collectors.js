'use strict';

function isIdentChar(ch) {
  return /[A-Za-z0-9_$]/.test(ch);
}

function skipWhitespace(text, start) {
  let i = start;
  while (i < text.length && /\s/.test(text[i])) i += 1;
  return i;
}

function parseBalanced(text, openIndex, openChar, closeChar) {
  if (text[openIndex] !== openChar) return null;
  let depth = 0;
  let i = openIndex;

  while (i < text.length) {
    const ch = text[i];
    const next = i + 1 < text.length ? text[i + 1] : '';

    if (ch === '\'' || ch === '"' || ch === '`') {
      const quote = ch;
      i += 1;
      while (i < text.length) {
        const c = text[i];
        if (c === '\\') {
          i += 2;
          continue;
        }
        if (c === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < text.length && text[i] !== '\n') i += 1;
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i + 1 < text.length && !(text[i] === '*' && text[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }

    if (ch === openChar) depth += 1;
    if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) {
        return {
          start: openIndex,
          end: i,
          text: text.slice(openIndex, i + 1),
          inner: text.slice(openIndex + 1, i),
        };
      }
    }
    i += 1;
  }

  return null;
}

function splitTopLevelArgs(text) {
  const out = [];
  let start = 0;
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let i = 0;

  while (i < text.length) {
    const ch = text[i];
    const next = i + 1 < text.length ? text[i + 1] : '';

    if (ch === '\'' || ch === '"' || ch === '`') {
      const quote = ch;
      i += 1;
      while (i < text.length) {
        const c = text[i];
        if (c === '\\') {
          i += 2;
          continue;
        }
        if (c === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < text.length && text[i] !== '\n') i += 1;
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i + 1 < text.length && !(text[i] === '*' && text[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }

    if (ch === '(') depthParen += 1;
    if (ch === ')') depthParen -= 1;
    if (ch === '{') depthBrace += 1;
    if (ch === '}') depthBrace -= 1;
    if (ch === '[') depthBracket += 1;
    if (ch === ']') depthBracket -= 1;

    if (ch === ',' && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
      out.push(text.slice(start, i).trim());
      start = i + 1;
    }
    i += 1;
  }

  out.push(text.slice(start).trim());
  return out.filter((item) => item.length > 0);
}

function findCallExpressions(text, calleeNames) {
  const out = [];
  const nameSet = new Set(calleeNames);
  let i = 0;

  while (i < text.length) {
    const ch = text[i];

    if (ch === '\'' || ch === '"' || ch === '`') {
      const quote = ch;
      i += 1;
      while (i < text.length) {
        const c = text[i];
        if (c === '\\') {
          i += 2;
          continue;
        }
        if (c === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    if (ch === '/' && i + 1 < text.length && text[i + 1] === '/') {
      i += 2;
      while (i < text.length && text[i] !== '\n') i += 1;
      continue;
    }

    if (ch === '/' && i + 1 < text.length && text[i + 1] === '*') {
      i += 2;
      while (i + 1 < text.length && !(text[i] === '*' && text[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }

    if (isIdentChar(ch)) {
      const start = i;
      i += 1;
      while (i < text.length && (isIdentChar(text[i]) || text[i] === '.')) i += 1;
      const token = text.slice(start, i);
      if (nameSet.has(token)) {
        const parenStart = skipWhitespace(text, i);
        if (text[parenStart] === '(') {
          const argsNode = parseBalanced(text, parenStart, '(', ')');
          if (argsNode) {
            out.push({
              callee: token,
              start,
              end: argsNode.end,
              argsText: argsNode.inner,
              args: splitTopLevelArgs(argsNode.inner),
            });
            i = argsNode.end + 1;
            continue;
          }
        }
      }
      continue;
    }

    i += 1;
  }

  return out;
}

function parseBooleanFlag(objectText, key) {
  const regex = new RegExp(`\\b${key}\\b\\s*:\\s*(true|false)`, 'i');
  const m = objectText.match(regex);
  if (!m) return null;
  return m[1].toLowerCase() === 'true';
}

function parseStringFlag(objectText, key) {
  const regex = new RegExp(`\\b${key}\\b\\s*:\\s*([\\\`'"])([^\\n"'\\\`]+?)\\1`, 'i');
  const m = objectText.match(regex);
  return m ? m[2] : null;
}

function extractObjectLiteral(argText) {
  const idx = argText.indexOf('{');
  if (idx === -1) return null;
  const node = parseBalanced(argText, idx, '{', '}');
  return node ? node.text : null;
}

function collectBrowserWindows(text, file, projectIndex) {
  const calls = findCallExpressions(text, ['BrowserWindow']);
  const out = [];

  for (const call of calls) {
    const before = text.slice(Math.max(0, call.start - 80), call.start);
    if (!/\bnew\s*$/.test(before)) continue;

    const firstArg = call.args[0] || '';
    const rootObj = extractObjectLiteral(firstArg);
    const webPrefsNode = rootObj && rootObj.match(/\bwebPreferences\b\s*:\s*({[\s\S]*})/);
    const webPrefs = webPrefsNode ? extractObjectLiteral(webPrefsNode[1]) : null;
    const lineCol = projectIndex.toLineColumn(file, call.start, text);

    const model = {
      file,
      start: call.start,
      end: call.end,
      line: lineCol.line,
      column: lineCol.column,
      webPreferences: {
        nodeIntegration: webPrefs ? parseBooleanFlag(webPrefs, 'nodeIntegration') : null,
        contextIsolation: webPrefs ? parseBooleanFlag(webPrefs, 'contextIsolation') : null,
        sandbox: webPrefs ? parseBooleanFlag(webPrefs, 'sandbox') : null,
        webSecurity: webPrefs ? parseBooleanFlag(webPrefs, 'webSecurity') : null,
        allowRunningInsecureContent: webPrefs ? parseBooleanFlag(webPrefs, 'allowRunningInsecureContent') : null,
        preload: webPrefs ? parseStringFlag(webPrefs, 'preload') : null,
      },
      load: null,
    };

    const assignMatch = before.match(/([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*new\s*$/);
    const varName = assignMatch ? assignMatch[1] : null;
    const tail = text.slice(call.end, Math.min(text.length, call.end + 2000));

    if (varName) {
      const loadRegex = new RegExp(`\\b${varName}\\.(loadURL|loadFile)\\s*\\(\\s*([\\\`'"])([^\\n"'\\\`]+?)\\2`, 'i');
      const loadMatch = tail.match(loadRegex);
      if (loadMatch) {
        const url = loadMatch[3];
        model.load = {
          method: loadMatch[1],
          value: url,
          remote: /^https?:\/\//i.test(url),
        };
      }
    }

    if (!model.load) {
      const anyLoad = tail.match(/\b(loadURL|loadFile)\s*\(\s*([`'"])([^\n"'`]+?)\2/i);
      if (anyLoad) {
        const url = anyLoad[3];
        model.load = {
          method: anyLoad[1],
          value: url,
          remote: /^https?:\/\//i.test(url),
        };
      }
    }

    out.push(model);
  }

  return out;
}

function collectContextBridge(text, file, projectIndex) {
  const calls = findCallExpressions(text, ['contextBridge.exposeInMainWorld']);
  return calls.map((call) => {
    const keyArg = call.args[0] || '';
    const m = keyArg.match(/^([`'"])([^`'"]+)\1$/);
    const loc = projectIndex.toLineColumn(file, call.start, text);
    return {
      file,
      line: loc.line,
      column: loc.column,
      key: m ? m[2] : '(dynamic)',
    };
  });
}

function detectSensitivePrimitives(handlerText) {
  const sinks = [];
  if (/\bfs\.(readFile|writeFile|appendFile|createWriteStream|createReadStream|rm|unlink|rename|chmod|chown)/.test(handlerText)) {
    sinks.push('fs');
  }
  if (/\b(shell\.(openExternal|openPath|showItemInFolder)|openExternal\s*\()/.test(handlerText)) {
    sinks.push('shell');
  }
  if (/\b(child_process\.)?(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\(/.test(handlerText)) {
    sinks.push('child_process');
  }

  return {
    sensitive: sinks.length > 0,
    sinks,
  };
}

function collectIpc(text, file, projectIndex) {
  const calls = findCallExpressions(text, ['ipcMain.on', 'ipcMain.handle', 'ipcMain.once']);
  return calls.map((call) => {
    const channelArg = call.args[0] || '';
    const channelMatch = channelArg.match(/^([`'"])([^`'"]+)\1$/);
    const handlerText = call.args[1] || '';
    const primitive = detectSensitivePrimitives(handlerText);
    const loc = projectIndex.toLineColumn(file, call.start, text);

    return {
      file,
      start: call.start,
      line: loc.line,
      column: loc.column,
      type: call.callee.replace('ipcMain.', ''),
      channel: channelMatch ? channelMatch[2] : '(dynamic)',
      primitive: primitive.sensitive ? 'sensitive' : 'normal',
      sinks: primitive.sinks,
    };
  });
}

module.exports = {
  collectBrowserWindows,
  collectContextBridge,
  collectIpc,
};
