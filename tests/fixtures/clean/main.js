const { app, BrowserWindow } = require('electron');
const path = require('path');

function createWindow() {
  const win = new BrowserWindow({
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      preload: path.join(__dirname, 'preload.js'),
    },
  });

  win.webContents.setWindowOpenHandler(({ url }) => {
    const parsed = new URL(url);
    if (parsed.origin === 'https://example.org') {
      return { action: 'allow' };
    }
    return { action: 'deny' };
  });

  win.loadURL('https://example.org');
}

app.whenReady().then(createWindow);
