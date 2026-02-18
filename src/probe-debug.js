'use strict';

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { spawn } = require('node:child_process');

function resolveExecutable(targetPath) {
  const absolute = path.resolve(targetPath);
  if (!fs.existsSync(absolute)) {
    throw new Error(`Path does not exist: ${absolute}`);
  }

  const stats = fs.statSync(absolute);
  if (stats.isFile()) {
    return absolute;
  }

  if (absolute.endsWith('.app') && process.platform === 'darwin') {
    const appName = path.basename(absolute, '.app');
    const candidate = path.join(absolute, 'Contents', 'MacOS', appName);
    if (!fs.existsSync(candidate)) {
      throw new Error(`Could not resolve macOS app executable: ${candidate}`);
    }
    return candidate;
  }

  throw new Error('Target is a directory; provide executable file or .app path');
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isPortOpen(port, host = '127.0.0.1') {
  return new Promise((resolve) => {
    const socket = new net.Socket();

    const done = (result) => {
      socket.removeAllListeners();
      try { socket.destroy(); } catch {}
      resolve(result);
    };

    socket.setTimeout(600);
    socket.once('connect', () => done(true));
    socket.once('error', () => done(false));
    socket.once('timeout', () => done(false));

    socket.connect(port, host);
  });
}

async function fetchJson(url) {
  try {
    const response = await fetch(url);
    if (!response.ok) return null;
    return await response.json();
  } catch {
    return null;
  }
}

async function fetchText(url) {
  try {
    const response = await fetch(url);
    if (!response.ok) return null;
    return await response.text();
  } catch {
    return null;
  }
}

function terminateProcess(child) {
  if (!child || child.killed) return;

  try {
    if (process.platform === 'win32') {
      spawn('taskkill', ['/PID', String(child.pid), '/F', '/T']);
    } else {
      process.kill(child.pid, 'SIGKILL');
    }
  } catch {
    // no-op
  }
}

function launchWithInspect(executable, port) {
  const args = [`--inspect=${port}`];
  return spawn(executable, args, {
    detached: false,
    stdio: 'ignore',
  });
}

function wsEvaluate(wsUrl, expression, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const WebSocketImpl = globalThis.WebSocket;
    if (!WebSocketImpl) {
      resolve({ ok: false, value: null, error: 'WebSocket runtime unavailable' });
      return;
    }

    let settled = false;
    let messageId = 1001;
    let ws;
    const done = (result) => {
      if (settled) return;
      settled = true;
      try { if (ws) ws.close(); } catch {}
      resolve(result);
    };

    const timer = setTimeout(() => done({ ok: false, value: null, error: 'timeout' }), timeoutMs);

    try {
      ws = new WebSocketImpl(wsUrl);
    } catch (error) {
      clearTimeout(timer);
      done({ ok: false, value: null, error: error.message });
      return;
    }

    ws.onopen = () => {
      const payload = {
        id: messageId,
        method: 'Runtime.evaluate',
        params: {
          expression,
          returnByValue: true,
          awaitPromise: false,
        },
      };
      try {
        ws.send(JSON.stringify(payload));
      } catch (error) {
        clearTimeout(timer);
        done({ ok: false, value: null, error: error.message });
      }
    };

    ws.onerror = () => {
      clearTimeout(timer);
      done({ ok: false, value: null, error: 'websocket-error' });
    };

    ws.onmessage = (event) => {
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }
      if (msg.id !== messageId) return;
      clearTimeout(timer);
      if (msg.result && msg.result.result) {
        done({ ok: true, value: msg.result.result.value, error: null });
      } else {
        done({ ok: false, value: null, error: msg.error ? msg.error.message : 'unknown-cdp-error' });
      }
    };
  });
}

async function probeDebugPort(targetPath, options = {}) {
  const port = Number.isFinite(options.port) ? options.port : 13337;
  const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : 10_000;
  const executable = resolveExecutable(targetPath);

  if (await isPortOpen(port)) {
    return {
      vulnerable: false,
      status: 'error',
      reason: `Port ${port} already in use before probe`,
      executable,
      port,
    };
  }

  const child = launchWithInspect(executable, port);

  const start = Date.now();
  let debuggerInfo = null;
  let debugTargets = [];

  try {
    while (Date.now() - start < timeoutMs) {
      const listJson = await fetchJson(`http://127.0.0.1:${port}/json/list`);
      const versionJson = await fetchJson(`http://127.0.0.1:${port}/json/version`);

      if (Array.isArray(listJson) && listJson.length > 0) {
        debuggerInfo = listJson;
        debugTargets = listJson.map((item) => ({
          id: item.id || null,
          type: item.type || null,
          title: item.title || null,
          url: item.url || null,
          webSocketDebuggerUrl: item.webSocketDebuggerUrl || null,
        }));
        break;
      }

      if (versionJson && typeof versionJson === 'object') {
        debuggerInfo = versionJson;
        break;
      }

      await sleep(300);
    }
  } finally {
    terminateProcess(child);
  }

  if (debuggerInfo) {
    return {
      vulnerable: true,
      status: 'vulnerable',
      reason: `Debugging endpoint opened on 127.0.0.1:${port} when launched with --inspect`,
      executable,
      port,
      debuggerInfo,
      debug_targets: debugTargets,
      references: ['https://github.com/r3ggi/electroniz3r'],
    };
  }

  return {
    vulnerable: false,
    status: 'not-detected',
    reason: `No debugger endpoint observed within ${timeoutMs}ms`,
    executable,
    port,
  };
}

async function cdpInventory(targetPath, options = {}) {
  const port = Number.isFinite(options.port) ? options.port : 13337;
  const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : 10_000;
  const executable = resolveExecutable(targetPath);
  const globalsToCheck = Array.isArray(options.globals) && options.globals.length > 0
    ? options.globals
    : ['__electronApi', 'electron', 'require', 'process'];

  if (await isPortOpen(port)) {
    return {
      status: 'error',
      executable,
      port,
      reason: `Port ${port} already in use before probe`,
      targets: [],
    };
  }

  const child = launchWithInspect(executable, port);
  const started = Date.now();
  let targets = [];

  try {
    while (Date.now() - started < timeoutMs) {
      const list = await fetchJson(`http://127.0.0.1:${port}/json/list`);
      if (Array.isArray(list) && list.length > 0) {
        targets = list;
        break;
      }
      await sleep(300);
    }

    const versionText = await fetchText(`http://127.0.0.1:${port}/json/version`);
    const inventory = [];
    for (const target of targets) {
      const globals = {};
      const wsUrl = target.webSocketDebuggerUrl || null;

      if (wsUrl) {
        for (const name of globalsToCheck) {
          const result = await wsEvaluate(wsUrl, `typeof globalThis["${name}"] !== "undefined"`, 3500);
          globals[name] = Boolean(result.ok && result.value === true);
        }
      }

      inventory.push({
        id: target.id || null,
        type: target.type || null,
        title: target.title || null,
        url: target.url || null,
        webSocketDebuggerUrl: wsUrl,
        globals,
      });
    }

    return {
      status: inventory.length > 0 ? 'ok' : 'no-targets',
      executable,
      port,
      reason: inventory.length > 0 ? 'CDP inventory collected' : 'No CDP targets observed',
      version: versionText,
      targets: inventory,
    };
  } finally {
    terminateProcess(child);
  }
}

module.exports = {
  probeDebugPort,
  cdpInventory,
};
