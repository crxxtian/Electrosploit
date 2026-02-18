# Electron Bounty Hunter

Deterministic Electron security scanner for bug bounty workflows.

It combines practical ideas from:
- Electronegativity (source-level misconfiguration checks)
- electroniz3r (runtime debugger exposure probing)
- ElectronVulnScanner (ASAR tamperability and fuse-focused packaged app triage)

## Why this is better than one-tool-only workflows

- Uses **three complementary engines**:
  - `scan`: source/unpacked app static analysis with exploit-chain correlation
  - `audit-app`: packaged app ASAR integrity and binary/fuse heuristics
  - `probe-debug`: runtime `--inspect` debugger endpoint verification
- Stays deterministic and reproducible: no LLM-only findings.
- Maps checks to modern Electron CVEs and hardening guidance.

## Research basis baked into rules

Core references used by this tool:
- Electron security checklist: <https://www.electronjs.org/docs/latest/tutorial/security>
- Electron fuses hardening: <https://www.electronjs.org/docs/latest/tutorial/fuses>
- Electron release/support policy: <https://www.electronjs.org/docs/latest/tutorial/electron-timelines>
- CVE-2023-39956 advisory: <https://github.com/electron/electron/security/advisories/GHSA-7x97-j373-85x5>
- CVE-2024-46992 advisory: <https://github.com/electron/electron/security/advisories/GHSA-xw5q-g62x-2qjc>
- CVE-2025-55305 advisory: <https://github.com/electron/electron/security/advisories/GHSA-vmqv-hx8q-j7mg>
- App-level case studies:
  - Joplin RCE chain (CVE-2024-49362): <https://advisories.gitlab.com/pkg/npm/joplin/CVE-2024-49362/>
  - Tabby fuse abuse (CVE-2025-22136): <https://github.com/advisories/GHSA-prcj-7rvc-26h4>

## Install / Run

No third-party npm dependencies are required.

```bash
cd electron-bounty-hunter
node src/cli.js --help
```

## Commands

```bash
# Static source/unpacked analysis
node src/cli.js scan /path/to/electron/source

# One-command bounty triage (path = single app; no path = installed app fleet)
node src/cli.js hunt /Applications/Notion.app --probe-debug
node src/cli.js hunt

# Deep mode (slower, wider source coverage)
node src/cli.js hunt /Applications/Notion.app --deep

# Deep scan including app.asar entries (default for scan/full)
node src/cli.js scan /Applications/Notion.app

# Packaged-app audit (asar integrity + fuse heuristics)
node src/cli.js audit-app /path/to/app-or-unpacked-dir

# Enumerate local Electron app installs (macOS currently supported)
node src/cli.js list-apps

# Batch audit installed Electron apps
node src/cli.js audit-installed

# Runtime debugger probe (electroniz3r-style idea)
node src/cli.js probe-debug /Applications/SomeElectron.app --port 13337 --timeout-ms 12000

# Combined view
node src/cli.js full /path/to/target

# JSON output
node src/cli.js scan /path/to/target --format json

# Optional: include dependency/test/minified code paths (higher noise)
node src/cli.js full /path/to/target --include-node-modules --include-tests --include-minified
```

## Detection highlights

- BrowserWindow/webPreferences risk flags:
  - `nodeIntegration: true`
  - `contextIsolation: false`
  - `sandbox: false`
  - `webSecurity: false`
  - `allowRunningInsecureContent: true`
- Navigation and popup review:
  - `will-navigate`, `new-window`, `setWindowOpenHandler`
- IPC and bridge exposure:
  - `ipcMain.on/handle` without sender validation
  - risky `contextBridge.exposeInMainWorld` exports
- Code execution sinks:
  - `eval`, `new Function`, `executeJavaScript`, `child_process.*`
- Dangerous runtime switches:
  - `--inspect`, `--remote-debugging-port`, `--disable-web-security`, etc.
- Electron version CVE matching from `package.json`
- ASAR integrity verification (file hash + block hash consistency)
- Installed-app inventory and batch triage (`list-apps`, `audit-installed`)
- Packaged app tamperability checks:
  - writable app bundle
  - writable app executable
  - writable `Contents/Resources`
  - writable `.asar` archives
  - writable extracted `resources/app` source directories

## Output

- Severity-ranked findings with location, evidence, remediation, and references.
- Derived attack-chain findings (cross-file correlation).
- Numeric risk score for triage.
- Profiles:
  - `bounty` (default): filters noisy hardening-only posture checks
  - `hardening`: shows full posture output

## Test

```bash
npm test
```

## Current limitations

- Static analysis is pattern-based (dependency-free), not full AST dataflow.
- Fuse state values are heuristically inferred unless validated with external packaging checks.
- Runtime probe requires launching the target app binary.
