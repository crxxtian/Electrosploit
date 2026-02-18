const { app, BrowserWindow } = require('electron');

function createWindow() {
  const win = new BrowserWindow({
    show: false,
    webPreferences: {
      nodeIntegration: true,
      contextIsolation: false,
      sandbox: false,
      allowRunningInsecureContent: true,
    },
  });

  win.loadURL('https://example.com');
}

app.on('ready', createWindow);
