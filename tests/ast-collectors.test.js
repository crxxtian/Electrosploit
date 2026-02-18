'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createProjectIndex } = require('../src/project-index');
const { collectBrowserWindows, collectContextBridge, collectIpc } = require('../src/ast-collectors');

test('collectBrowserWindows captures webPreferences and load target', () => {
  const code = `
    const win = new BrowserWindow({
      webPreferences: {
        nodeIntegration: true,
        contextIsolation: false,
        sandbox: false,
        webSecurity: false,
        preload: 'preload.js',
      },
    });
    win.loadURL('https://example.com');
  `;

  const index = createProjectIndex();
  index.addFile('main.js', code, 'local');
  const windows = collectBrowserWindows(code, 'main.js', index);

  assert.equal(windows.length, 1);
  assert.equal(windows[0].webPreferences.nodeIntegration, true);
  assert.equal(windows[0].webPreferences.contextIsolation, false);
  assert.equal(windows[0].load.remote, true);
});

test('collectContextBridge extracts exposed keys', () => {
  const code = `contextBridge.exposeInMainWorld('api', { open: () => ipcRenderer.invoke('open') });`;
  const index = createProjectIndex();
  index.addFile('preload.js', code, 'local');

  const bridges = collectContextBridge(code, 'preload.js', index);
  assert.equal(bridges.length, 1);
  assert.equal(bridges[0].key, 'api');
});

test('collectIpc marks sensitive primitives', () => {
  const code = `
    ipcMain.handle('write-file', async (_event, payload) => {
      await fs.writeFile(payload.path, payload.content);
    });
  `;
  const index = createProjectIndex();
  index.addFile('ipc.js', code, 'local');

  const ipc = collectIpc(code, 'ipc.js', index);
  assert.equal(ipc.length, 1);
  assert.equal(ipc[0].channel, 'write-file');
  assert.equal(ipc[0].primitive, 'sensitive');
  assert.deepEqual(ipc[0].sinks, ['fs']);
});

