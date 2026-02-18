'use strict';

const path = require('node:path');
const { indexToLineColumn, lineAt, toPosix, buildEvidenceBlock } = require('./utils');
const { REFERENCES } = require('./references');

const DANGEROUS_CHROMIUM_SWITCHES = [
  'ignore-certificate-errors',
  'disable-web-security',
  'allow-running-insecure-content',
  'allow-file-access-from-files',
  'no-sandbox',
  'reduce-security-for-testing',
  'unsafely-treat-insecure-origin-as-secure',
  'remote-debugging-port',
  'remote-debugging-address',
  'inspect',
  'inspect-brk',
  'node-options',
];

const PROTOCOL_METHODS = [
  'setAsDefaultProtocolClient',
  'registerFileProtocol',
  'registerHttpProtocol',
  'registerStringProtocol',
  'registerBufferProtocol',
  'registerStreamProtocol',
  'registerStandardSchemes',
  'registerServiceWorkerSchemes',
  'registerURLSchemeAsPrivileged',
  'registerURLSchemeAsBypassingCSP',
];

function createScanState() {
  return {
    flags: {
      nodeIntegrationTrue: false,
      contextIsolationFalse: false,
      sandboxFalse: false,
      remoteHttp: false,
      externalContent: false,
      contextBridgeDangerous: false,
    },
    evidence: {
      nodeIntegrationFiles: new Set(),
      contextIsolationFiles: new Set(),
      remoteHttpFiles: new Set(),
      ipcFilesWithoutSenderValidation: new Set(),
      fuseConfigFiles: new Set(),
    },
    ipc: {
      totalHandlers: 0,
      handlersWithoutSenderValidation: 0,
      dangerousChannelHandlers: 0,
      hasSenderValidationAnywhere: false,
    },
    fuses: {
      runAsNode: false,
      nodeCliInspect: false,
      nodeOptionsEnv: false,
    },
  };
}

function addFinding(findings, file, text, index, base, matchLength = 1) {
  const loc = indexToLineColumn(text, Math.max(index, 0));
  const evidenceBlock = buildEvidenceBlock(text, index, index + Math.max(1, matchLength));

  findings.push({
    id: base.id,
    title: base.title,
    severity: base.severity,
    confidence: base.confidence || 'firm',
    category: base.category || 'static-analysis',
    file,
    file_path: file,
    line: loc.line,
    column: loc.column,
    line_start: evidenceBlock.lineStart,
    line_end: evidenceBlock.lineEnd,
    snippet: evidenceBlock.snippet,
    evidence: base.evidence || lineAt(text, loc.line),
    recommendation: base.recommendation,
    references: base.references || [REFERENCES.electronSecurityChecklist],
    cve: base.cve,
    cwe: base.cwe,
    tags: base.tags || [],
  });
}

function markWebPreferenceRisk(state, key, value, relFile) {
  if (key === 'nodeIntegration' && value === 'true') {
    state.flags.nodeIntegrationTrue = true;
    state.evidence.nodeIntegrationFiles.add(relFile);
  }
  if (key === 'contextIsolation' && value === 'false') {
    state.flags.contextIsolationFalse = true;
    state.evidence.contextIsolationFiles.add(relFile);
  }
  if (key === 'sandbox' && value === 'false') {
    state.flags.sandboxFalse = true;
  }
}

function scanWebPreferences(findings, absFile, relFile, text, state) {
  const settingRegex = /\b(nodeIntegration(?:InWorker|InSubFrames)?|contextIsolation|sandbox|enableRemoteModule|webSecurity|allowRunningInsecureContent|experimentalFeatures)\b\s*:\s*(true|false)/g;

  const riskMap = {
    nodeIntegration: {
      expected: 'false',
      severity: 'HIGH',
      id: 'EH_NODE_INTEGRATION',
      title: 'nodeIntegration enabled',
      recommendation: 'Set nodeIntegration to false and expose only minimal APIs via preload + contextBridge.',
    },
    nodeIntegrationInWorker: {
      expected: 'false',
      severity: 'MEDIUM',
      id: 'EH_NODE_INTEGRATION_WORKER',
      title: 'nodeIntegrationInWorker enabled',
      recommendation: 'Disable nodeIntegrationInWorker unless strictly required.',
    },
    nodeIntegrationInSubFrames: {
      expected: 'false',
      severity: 'MEDIUM',
      id: 'EH_NODE_INTEGRATION_SUBFRAMES',
      title: 'nodeIntegrationInSubFrames enabled',
      recommendation: 'Disable nodeIntegrationInSubFrames to reduce iframe attack surface.',
    },
    contextIsolation: {
      expected: 'true',
      severity: 'HIGH',
      id: 'EH_CONTEXT_ISOLATION',
      title: 'contextIsolation disabled',
      recommendation: 'Set contextIsolation to true for renderer isolation.',
    },
    sandbox: {
      expected: 'true',
      severity: 'HIGH',
      id: 'EH_SANDBOX_DISABLED',
      title: 'renderer sandbox disabled',
      recommendation: 'Set sandbox to true where possible.',
    },
    enableRemoteModule: {
      expected: 'false',
      severity: 'MEDIUM',
      id: 'EH_REMOTE_MODULE',
      title: 'enableRemoteModule enabled',
      recommendation: 'Disable remote module and migrate to explicit IPC.',
    },
    webSecurity: {
      expected: 'true',
      severity: 'MEDIUM',
      id: 'EH_WEB_SECURITY_DISABLED',
      title: 'webSecurity disabled',
      recommendation: 'Keep webSecurity enabled and isolate trusted origins.',
    },
    allowRunningInsecureContent: {
      expected: 'false',
      severity: 'MEDIUM',
      id: 'EH_INSECURE_CONTENT',
      title: 'allowRunningInsecureContent enabled',
      recommendation: 'Disable allowRunningInsecureContent and enforce HTTPS for all resources.',
    },
    experimentalFeatures: {
      expected: 'false',
      severity: 'LOW',
      id: 'EH_EXPERIMENTAL_FEATURES',
      title: 'experimentalFeatures enabled',
      recommendation: 'Disable experimental features in production builds.',
    },
  };

  let match;
  while ((match = settingRegex.exec(text)) !== null) {
    const key = match[1];
    const value = match[2];
    markWebPreferenceRisk(state, key, value, relFile);
  }

  const preloadRegex = /\bpreload\s*:\s*([`'"])([^`'"\n]+)\1/g;
  while ((match = preloadRegex.exec(text)) !== null) {
    addFinding(findings, relFile, text, match.index, {
      id: 'EH_PRELOAD_PRESENT',
      title: 'Preload script is configured',
      severity: 'INFO',
      confidence: 'certain',
      category: 'manual-review',
      evidence: `preload: ${match[2]}`,
      recommendation: 'Review exposed APIs in preload and ensure contextBridge only exposes safe wrappers.',
      references: [REFERENCES.electronSecurityChecklist],
      tags: ['preload'],
    });
  }
}

function scanHtmlWebviewSettings(findings, relFile, text) {
  const webviewRegex = /<webview[^>]*>/gi;
  let match;
  while ((match = webviewRegex.exec(text)) !== null) {
    const tag = match[0];
    const lowered = tag.toLowerCase();

    if (lowered.includes('nodeintegration') || lowered.includes('nodeintegrationinsubframes')) {
      addFinding(findings, relFile, text, match.index, {
        id: 'EH_WEBVIEW_NODE_INTEGRATION',
        title: 'webview enables node integration',
        severity: 'HIGH',
        confidence: 'firm',
        evidence: tag,
        recommendation: 'Remove nodeintegration on <webview> unless absolutely required.',
        references: [REFERENCES.electronSecurityChecklist],
        cwe: 'CWE-94',
        tags: ['webview', 'nodeintegration'],
      });
    }

    if (lowered.includes('disablewebsecurity')) {
      addFinding(findings, relFile, text, match.index, {
        id: 'EH_WEBVIEW_DISABLE_WEB_SECURITY',
        title: 'webview disables web security',
        severity: 'MEDIUM',
        confidence: 'firm',
        evidence: tag,
        recommendation: 'Do not disable web security in webviews.',
        references: [REFERENCES.electronSecurityChecklist],
        cwe: 'CWE-346',
        tags: ['webview', 'websecurity'],
      });
    }

    if (lowered.includes('allowpopups')) {
      addFinding(findings, relFile, text, match.index, {
        id: 'EH_WEBVIEW_ALLOW_POPUPS',
        title: 'webview allows popups',
        severity: 'MEDIUM',
        confidence: 'tentative',
        evidence: tag,
        recommendation: 'Disable webview popups unless explicitly gated by allowlist checks.',
        references: [REFERENCES.electronSecurityChecklist],
        tags: ['webview', 'popups'],
      });
    }
  }
}

function scanRemoteLoading(findings, relFile, text, state) {
  const loadUrlLiteralRegex = /\bloadURL\s*\(\s*([`'"])([^`'"\n]+)\1/g;
  let match;

  while ((match = loadUrlLiteralRegex.exec(text)) !== null) {
    const url = match[2].trim();
    const isHttp = /^http:\/\//i.test(url);
    const isExternal = /^https?:\/\//i.test(url);

    if (!isExternal) continue;

    state.flags.externalContent = true;
    if (isHttp) {
      state.flags.remoteHttp = true;
      state.evidence.remoteHttpFiles.add(relFile);
      addFinding(findings, relFile, text, match.index, {
        id: 'EH_HTTP_LOADURL',
        title: 'BrowserWindow loads HTTP content',
        severity: 'HIGH',
        confidence: 'certain',
        evidence: `loadURL(${url})`,
        recommendation: 'Use HTTPS with strict origin allowlisting and certificate validation.',
        references: [REFERENCES.electronSecurityChecklist],
        cwe: 'CWE-319',
        tags: ['navigation', 'remote-content'],
      });
    } else {
      addFinding(findings, relFile, text, match.index, {
        id: 'EH_REMOTE_LOADURL',
        title: 'BrowserWindow loads external HTTPS content',
        severity: 'MEDIUM',
        confidence: 'firm',
        category: 'manual-review',
        evidence: `loadURL(${url})`,
        recommendation: 'Ensure strict domain allowlist and safe navigation handling.',
        references: [REFERENCES.electronSecurityChecklist],
        tags: ['navigation', 'remote-content'],
      });
    }
  }
}

function looksLikeLiteral(arg) {
  const trimmed = arg.trim();
  return /^([`'"]).*\1$/s.test(trimmed);
}

function scanOpenExternal(findings, relFile, text) {
  const regex = /\bopenExternal\s*\(([^\n;]+)\)/g;
  let match;

  while ((match = regex.exec(text)) !== null) {
    const arg = match[1].trim();
    if (looksLikeLiteral(arg)) continue;

    addFinding(findings, relFile, text, match.index, {
      id: 'EH_OPEN_EXTERNAL_TAINTED',
      title: 'shell.openExternal called with non-literal input',
      severity: 'MEDIUM',
      confidence: 'tentative',
      category: 'manual-review',
      evidence: `openExternal(${arg})`,
      recommendation: 'Validate protocol and host using a strict allowlist before calling openExternal.',
      references: [REFERENCES.electronSecurityChecklist],
      cwe: 'CWE-20',
      tags: ['shell', 'tainted-input'],
    });
  }
}

function scanDangerousExecution(findings, relFile, text) {
  const patterns = [
    { regex: /\beval\s*\(([^)]{1,300})\)/g, sink: 'eval' },
    { regex: /\bnew\s+Function\s*\(([^)]{1,300})\)/g, sink: 'new Function' },
    { regex: /\bexecuteJavaScript\s*\(([^)]{1,300})\)/g, sink: 'executeJavaScript' },
  ];

  for (const pattern of patterns) {
    let match;
    while ((match = pattern.regex.exec(text)) !== null) {
      const arg = match[1].trim();
      if (!arg || arg.length > 250) continue;
      if (looksLikeLiteral(arg)) continue;

      addFinding(findings, relFile, text, match.index, {
        id: 'EH_DANGEROUS_DYNAMIC_EXEC',
        title: 'Dynamic code execution sink with non-literal input',
        severity: 'HIGH',
        confidence: 'firm',
        evidence: `${pattern.sink}(${arg})`,
        recommendation: 'Eliminate dynamic execution sinks or gate them behind strict trusted input validation.',
        references: [REFERENCES.electronSecurityChecklist],
        cwe: 'CWE-94',
        tags: ['code-execution', pattern.sink],
      });
    }
  }

  const childProcRegex = /\b(?:child_process\.)?(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\(/g;
  let childMatch;
  while ((childMatch = childProcRegex.exec(text)) !== null) {
    addFinding(findings, relFile, text, childMatch.index, {
      id: 'EH_CHILD_PROCESS_USAGE',
      title: `child_process.${childMatch[1]} used`,
      severity: 'MEDIUM',
      confidence: 'tentative',
      category: 'manual-review',
      evidence: `child_process.${childMatch[1]}(...)`,
      recommendation: 'Treat command execution code as high risk and ensure all inputs are trusted and constrained.',
      references: [REFERENCES.electronSecurityChecklist],
      cwe: 'CWE-78',
      tags: ['child-process'],
    });
  }
}

function scanNavigationControls(findings, relFile, text) {
  const navRegex = /\.(on)\s*\(\s*([`'"])(will-navigate|new-window)\2/g;
  const openHandlerRegex = /\.setWindowOpenHandler\s*\(/g;
  const windowOpenRegex = /\bwindow\.open\s*\(/g;
  const allowlistHint = /(new\s+URL\s*\(|allowedOrigins|allowedDomains|allowlist|whitelist|origin\s*===|startsWith\s*\()/i;

  let match;
  while ((match = navRegex.exec(text)) !== null) {
    const hasAllowlist = allowlistHint.test(text.slice(match.index, match.index + 800));
    addFinding(findings, relFile, text, match.index, {
      id: 'EH_NAVIGATION_HANDLER_REVIEW',
      title: `${match[3]} handler requires strict URL allowlist review`,
      severity: hasAllowlist ? 'INFO' : 'HIGH',
      confidence: hasAllowlist ? 'tentative' : 'firm',
      category: 'manual-review',
      evidence: `${match[3]} handler`,
      recommendation: 'Reject unknown origins and enforce exact allowlists for navigations/windows.',
      references: [REFERENCES.electronSecurityChecklist],
      tags: ['navigation'],
    }, match[0].length);
  }

  while ((match = openHandlerRegex.exec(text)) !== null) {
    const hasAllowlist = allowlistHint.test(text.slice(match.index, match.index + 800));
    addFinding(findings, relFile, text, match.index, {
      id: 'EH_WINDOW_OPEN_HANDLER_REVIEW',
      title: 'setWindowOpenHandler requires strict allowlist review',
      severity: hasAllowlist ? 'INFO' : 'HIGH',
      confidence: hasAllowlist ? 'tentative' : 'firm',
      category: 'manual-review',
      evidence: 'setWindowOpenHandler(...)',
      recommendation: 'Return deny by default and allow only explicit trusted origins.',
      references: [REFERENCES.electronSecurityChecklist],
      tags: ['navigation', 'window-open'],
    }, match[0].length);
  }

  while ((match = windowOpenRegex.exec(text)) !== null) {
    addFinding(findings, relFile, text, match.index, {
      id: 'EH_WINDOW_OPEN_MANUAL_REVIEW',
      title: 'window.open usage requires trust review',
      severity: 'INFO',
      confidence: 'tentative',
      category: 'manual-review',
      evidence: 'window.open(...)',
      recommendation: 'Ensure window.open is restricted to trusted origins or disabled.',
      references: [REFERENCES.electronSecurityChecklist],
      tags: ['renderer', 'window-open'],
    }, match[0].length);
  }
}

function scanIpc(findings, relFile, text, state) {
  const ipcRegex = /\bipcMain\.(on|handle|once)\s*\(\s*([`'"])([^`'"]+)\2/g;
  const senderValidationRegex = /(senderFrame\.url|sender\.getURL\s*\(|new\s+URL\s*\(|validateSender|trustedOrigins|allowedOrigins|origin\s*===)/i;

  const hasSenderValidation = senderValidationRegex.test(text);
  if (hasSenderValidation) {
    state.ipc.hasSenderValidationAnywhere = true;
  }

  let match;
  let handlersInFile = 0;
  while ((match = ipcRegex.exec(text)) !== null) {
    handlersInFile += 1;
    state.ipc.totalHandlers += 1;

    const channel = match[3];
    const dangerousChannel = /(exec|spawn|shell|eval|terminal|cmd|powershell|open-external|openexternal)/i.test(channel);

    addFinding(findings, relFile, text, match.index, {
      id: 'EH_IPC_HANDLER',
      title: `ipcMain.${match[1]} handler found (${channel})`,
      severity: dangerousChannel ? 'HIGH' : 'MEDIUM',
      confidence: dangerousChannel ? 'firm' : 'tentative',
      category: 'manual-review',
      evidence: `ipcMain.${match[1]}('${channel}')`,
      recommendation: 'Validate sender origin and sanitize inputs for every IPC handler.',
      references: [REFERENCES.electronSecurityChecklist],
      cwe: 'CWE-20',
      tags: ['ipc', 'main-process'],
    });

    if (dangerousChannel) {
      state.ipc.dangerousChannelHandlers += 1;
    }
  }

  if (handlersInFile > 0 && !hasSenderValidation) {
    state.ipc.handlersWithoutSenderValidation += handlersInFile;
    state.evidence.ipcFilesWithoutSenderValidation.add(relFile);

    addFinding(findings, relFile, text, text.search(/ipcMain\.(on|handle|once)/), {
      id: 'EH_IPC_MISSING_SENDER_VALIDATION',
      title: 'IPC handlers found without clear sender origin validation',
      severity: 'HIGH',
      confidence: 'tentative',
      category: 'manual-review',
      evidence: 'No senderFrame/sender URL validation pattern found near IPC handlers',
      recommendation: 'Apply strict sender allowlist checks before processing any IPC message.',
      references: [REFERENCES.electronSecurityChecklist],
      cwe: 'CWE-20',
      tags: ['ipc', 'sender-validation'],
    });
  }
}

function scanContextBridge(findings, relFile, text, state) {
  const exposeRegex = /\bcontextBridge\.exposeInMainWorld\s*\(\s*([`'"])([^`'"]+)\1\s*,\s*({[\s\S]{0,2000}?})\s*\)/g;

  let match;
  while ((match = exposeRegex.exec(text)) !== null) {
    const apiName = match[2];
    const apiBody = match[3];

    addFinding(findings, relFile, text, match.index, {
      id: 'EH_CONTEXT_BRIDGE_EXPOSED',
      title: `contextBridge exposes ${apiName}`,
      severity: 'INFO',
      confidence: 'certain',
      category: 'manual-review',
      evidence: `contextBridge.exposeInMainWorld('${apiName}', ...)`,
      recommendation: 'Expose minimal, argument-validated wrappers only.',
      references: [REFERENCES.electronSecurityChecklist],
      tags: ['preload', 'contextBridge'],
    });

    const dangerous = /(exec|spawn|fork|openExternal|shell\.|eval\(|new\s+Function|ipcRenderer\.(send|invoke))/i.test(apiBody);
    if (dangerous) {
      state.flags.contextBridgeDangerous = true;

      addFinding(findings, relFile, text, match.index, {
        id: 'EH_CONTEXT_BRIDGE_DANGEROUS_API',
        title: 'contextBridge exposes potentially dangerous execution/IPC primitives',
        severity: 'HIGH',
        confidence: 'firm',
        evidence: `contextBridge API '${apiName}' includes high-risk primitives`,
        recommendation: 'Remove dangerous primitives from renderer-facing APIs; use strict capability-based wrappers.',
        references: [REFERENCES.electronSecurityChecklist],
        cwe: 'CWE-693',
        tags: ['preload', 'contextBridge', 'ipc'],
      });
    }
  }
}

function scanPermissions(findings, relFile, text) {
  const permRegex = /\bsetPermissionRequestHandler\s*\(/g;
  let match;
  while ((match = permRegex.exec(text)) !== null) {
    const nearby = text.slice(match.index, match.index + 500);
    const grantsAll = /callback\s*\(\s*true\s*\)/.test(nearby);

    addFinding(findings, relFile, text, match.index, {
      id: 'EH_PERMISSION_REQUEST_HANDLER',
      title: 'Custom permission request handler detected',
      severity: grantsAll ? 'HIGH' : 'MEDIUM',
      confidence: 'tentative',
      category: 'manual-review',
      evidence: grantsAll ? 'setPermissionRequestHandler with callback(true)' : 'setPermissionRequestHandler(...)',
      recommendation: 'Validate origin + permission type; deny by default.',
      references: [REFERENCES.electronSecurityChecklist],
      cwe: 'CWE-862',
      tags: ['permissions'],
    });
  }
}

function scanCommandLineSwitches(findings, relFile, text) {
  const switchRegex = /\b(?:appendSwitch|appendArgument)\s*\(\s*([`'"])([^`'"\n]+)\1/g;
  let match;

  while ((match = switchRegex.exec(text)) !== null) {
    const value = match[2].toLowerCase();
    const dangerous = DANGEROUS_CHROMIUM_SWITCHES.some((entry) => value.includes(entry));
    if (!dangerous) continue;

    addFinding(findings, relFile, text, match.index, {
      id: 'EH_DANGEROUS_CHROMIUM_SWITCH',
      title: `Dangerous Chromium/Electron switch detected (${value})`,
      severity: 'MEDIUM',
      confidence: 'firm',
      evidence: value,
      recommendation: 'Remove dangerous runtime switches in production builds.',
      references: [REFERENCES.electronSecurityChecklist],
      cwe: 'CWE-693',
      tags: ['runtime-flags'],
    });
  }

  const debugFlagRegex = /--(?:inspect|inspect-brk|remote-debugging-port|remote-debugging-address)/g;
  let debugMatch;
  while ((debugMatch = debugFlagRegex.exec(text)) !== null) {
    addFinding(findings, relFile, text, debugMatch.index, {
      id: 'EH_DEBUG_PORT_EXPOSURE',
      title: 'Debugging flag appears in source/config',
      severity: 'HIGH',
      confidence: 'tentative',
      category: 'manual-review',
      evidence: debugMatch[0],
      recommendation: 'Do not ship debugger arguments in production executables.',
      references: [REFERENCES.electronSecurityChecklist],
      cwe: 'CWE-489',
      tags: ['debug-port'],
    });
  }
}

function scanProtocolHandlers(findings, relFile, text) {
  for (const method of PROTOCOL_METHODS) {
    const regex = new RegExp(`\\b${method}\\s*\\(`, 'g');
    let match;

    while ((match = regex.exec(text)) !== null) {
      addFinding(findings, relFile, text, match.index, {
        id: 'EH_PROTOCOL_HANDLER_REVIEW',
        title: `Protocol handler API used (${method})`,
        severity: 'MEDIUM',
        confidence: 'tentative',
        category: 'manual-review',
        evidence: `${method}(...)`,
        recommendation: 'Review protocol registration for origin confusion and privilege escalation paths.',
        references: [REFERENCES.electronSecurityChecklist],
        tags: ['protocol-handler'],
      });
    }
  }
}

function scanSecurityWarningsDisable(findings, relFile, text) {
  const regex = /ELECTRON_DISABLE_SECURITY_WARNINGS/g;
  let match;

  while ((match = regex.exec(text)) !== null) {
    addFinding(findings, relFile, text, match.index, {
      id: 'EH_SECURITY_WARNINGS_DISABLED',
      title: 'ELECTRON_DISABLE_SECURITY_WARNINGS is set',
      severity: 'INFO',
      confidence: 'certain',
      category: 'hardening',
      evidence: 'ELECTRON_DISABLE_SECURITY_WARNINGS',
      recommendation: 'Keep security warnings enabled in development and security review builds.',
      references: [REFERENCES.electronSecurityChecklist],
      tags: ['hardening'],
    });
  }
}

function scanFuseConfiguration(findings, relFile, text, state) {
  const runAsNodeEnabled = /\bRunAsNode\b\s*[:=]\s*true/i.test(text);
  const nodeCliInspectEnabled = /\bEnableNodeCliInspectArguments\b\s*[:=]\s*true/i.test(text);
  const nodeOptionsEnabled = /\bEnableNodeOptionsEnvironmentVariable\b\s*[:=]\s*true/i.test(text);

  if (!runAsNodeEnabled && !nodeCliInspectEnabled && !nodeOptionsEnabled) {
    return;
  }

  state.evidence.fuseConfigFiles.add(relFile);
  if (runAsNodeEnabled) state.fuses.runAsNode = true;
  if (nodeCliInspectEnabled) state.fuses.nodeCliInspect = true;
  if (nodeOptionsEnabled) state.fuses.nodeOptionsEnv = true;

  if (runAsNodeEnabled) {
    addFinding(findings, relFile, text, text.search(/RunAsNode/i), {
      id: 'EH_FUSE_RUN_AS_NODE',
      title: 'Electron fuse RunAsNode appears enabled',
      severity: 'HIGH',
      confidence: 'firm',
      evidence: 'RunAsNode: true',
      recommendation: 'Set RunAsNode=false for production builds.',
      references: [REFERENCES.electronFuses, REFERENCES.tabbyCaseStudy],
      cve: 'CVE-2025-22136',
      tags: ['fuses', 'run-as-node'],
    });
  }

  if (nodeCliInspectEnabled) {
    addFinding(findings, relFile, text, text.search(/EnableNodeCliInspectArguments/i), {
      id: 'EH_FUSE_NODE_CLI_INSPECT',
      title: 'Electron fuse EnableNodeCliInspectArguments appears enabled',
      severity: 'HIGH',
      confidence: 'firm',
      evidence: 'EnableNodeCliInspectArguments: true',
      recommendation: 'Set EnableNodeCliInspectArguments=false for production builds.',
      references: [REFERENCES.electronFuses, REFERENCES.tabbyCaseStudy],
      cve: 'CVE-2025-22136',
      tags: ['fuses', 'inspect'],
    });
  }

  if (nodeOptionsEnabled) {
    addFinding(findings, relFile, text, text.search(/EnableNodeOptionsEnvironmentVariable/i), {
      id: 'EH_FUSE_NODE_OPTIONS_ENV',
      title: 'Electron fuse EnableNodeOptionsEnvironmentVariable appears enabled',
      severity: 'HIGH',
      confidence: 'firm',
      evidence: 'EnableNodeOptionsEnvironmentVariable: true',
      recommendation: 'Set EnableNodeOptionsEnvironmentVariable=false for production builds.',
      references: [REFERENCES.electronFuses, REFERENCES.tabbyCaseStudy],
      cve: 'CVE-2025-22136',
      tags: ['fuses', 'node-options'],
    });
  }
}

function analyzeTextFile(absFile, rootDir, text, state, findings) {
  const relFile = toPosix(path.relative(rootDir, absFile));

  scanWebPreferences(findings, absFile, relFile, text, state);
  scanHtmlWebviewSettings(findings, relFile, text);
  scanRemoteLoading(findings, relFile, text, state);
  scanOpenExternal(findings, relFile, text);
  scanDangerousExecution(findings, relFile, text);
  scanIpc(findings, relFile, text, state);
  scanContextBridge(findings, relFile, text, state);
  scanNavigationControls(findings, relFile, text);
  scanPermissions(findings, relFile, text);
  scanCommandLineSwitches(findings, relFile, text);
  scanProtocolHandlers(findings, relFile, text);
  scanSecurityWarningsDisable(findings, relFile, text);
  scanFuseConfiguration(findings, relFile, text, state);
}

function analyzeVirtualFile(relFile, text, state, findings) {
  const syntheticPath = relFile;

  scanWebPreferences(findings, syntheticPath, relFile, text, state);
  scanHtmlWebviewSettings(findings, relFile, text);
  scanRemoteLoading(findings, relFile, text, state);
  scanOpenExternal(findings, relFile, text);
  scanDangerousExecution(findings, relFile, text);
  scanIpc(findings, relFile, text, state);
  scanContextBridge(findings, relFile, text, state);
  scanNavigationControls(findings, relFile, text);
  scanPermissions(findings, relFile, text);
  scanCommandLineSwitches(findings, relFile, text);
  scanProtocolHandlers(findings, relFile, text);
  scanSecurityWarningsDisable(findings, relFile, text);
  scanFuseConfiguration(findings, relFile, text, state);
}

function finalizeDerivedFindings(state, findings) {
  if (state.flags.remoteHttp && state.flags.nodeIntegrationTrue) {
    findings.push({
      id: 'EH_CHAIN_REMOTE_HTTP_NODE_INTEGRATION',
      title: 'Exploit chain: remote HTTP content + nodeIntegration can lead to XSS->RCE',
      severity: 'CRITICAL',
      confidence: 'firm',
      category: 'attack-chain',
      file: '(cross-file)',
      line: 1,
      column: 1,
      evidence: `HTTP loadURL files: ${[...state.evidence.remoteHttpFiles].join(', ')} | nodeIntegration files: ${[...state.evidence.nodeIntegrationFiles].join(', ')}`,
      recommendation: 'Disable nodeIntegration and serve only trusted HTTPS content with strict navigation controls.',
      references: [REFERENCES.electronSecurityChecklist, REFERENCES.joplinCaseStudy],
      cve: 'CVE-2024-49362',
      cwe: 'CWE-94',
      tags: ['attack-chain', 'xss-to-rce'],
    });
  }

  if (state.ipc.totalHandlers > 0 && state.ipc.handlersWithoutSenderValidation > 0 && !state.ipc.hasSenderValidationAnywhere) {
    findings.push({
      id: 'EH_CHAIN_IPC_SENDER_VALIDATION',
      title: 'Exploit chain: IPC handlers without sender validation',
      severity: 'HIGH',
      confidence: 'tentative',
      category: 'attack-chain',
      file: '(cross-file)',
      line: 1,
      column: 1,
      evidence: `IPC files without sender checks: ${[...state.evidence.ipcFilesWithoutSenderValidation].join(', ')}`,
      recommendation: 'Implement strict sender origin validation in every IPC handler path.',
      references: [REFERENCES.electronSecurityChecklist],
      cwe: 'CWE-20',
      tags: ['attack-chain', 'ipc'],
    });
  }

  if (state.fuses.runAsNode && state.fuses.nodeCliInspect && state.fuses.nodeOptionsEnv) {
    findings.push({
      id: 'EH_CHAIN_FUSE_TRIPLE',
      title: 'Exploit chain: insecure Electron fuses (RunAsNode + Inspect + NODE_OPTIONS)',
      severity: 'CRITICAL',
      confidence: 'firm',
      category: 'attack-chain',
      file: '(cross-file)',
      line: 1,
      column: 1,
      evidence: `Fuse config files: ${[...state.evidence.fuseConfigFiles].join(', ')}`,
      recommendation: 'Disable these fuses in production builds; verify final packaged app fuses during CI release.',
      references: [REFERENCES.electronFuses, REFERENCES.tabbyCaseStudy],
      cve: 'CVE-2025-22136',
      tags: ['attack-chain', 'fuses'],
    });
  }

  if (state.flags.contextBridgeDangerous && state.flags.contextIsolationFalse) {
    findings.push({
      id: 'EH_CHAIN_CONTEXT_BRIDGE_ISOLATION',
      title: 'Exploit chain: dangerous contextBridge exposure with contextIsolation disabled',
      severity: 'CRITICAL',
      confidence: 'firm',
      category: 'attack-chain',
      file: '(cross-file)',
      line: 1,
      column: 1,
      evidence: 'contextBridge dangerous APIs + contextIsolation:false',
      recommendation: 'Enable contextIsolation and expose only safe minimal bridge methods.',
      references: [REFERENCES.electronSecurityChecklist],
      cwe: 'CWE-693',
      tags: ['attack-chain', 'context-bridge'],
    });
  }
}

module.exports = {
  createScanState,
  analyzeTextFile,
  analyzeVirtualFile,
  finalizeDerivedFindings,
  DANGEROUS_CHROMIUM_SWITCHES,
};
