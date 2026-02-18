const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('api', {
  run(command) {
    return ipcRenderer.send('run-cmd', command);
  },
});
