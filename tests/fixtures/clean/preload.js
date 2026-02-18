const { contextBridge } = require('electron');

contextBridge.exposeInMainWorld('versionApi', {
  getVersion() {
    return '1.0.0';
  },
});
