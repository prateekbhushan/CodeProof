# CodeProof VS Code Extension

Native VS Code diagnostics, hover proofs, and side-by-side diff Quick Fixes for **C** (`.c`) and **Python** (`.py`), consuming CodeProof's `--json` audit schema (`v1.1.0`) with `--no-prompt`.

## Prerequisites
- CodeProof CLI installed in the workspace `.venv` (`.venv/Scripts/codeproof.exe` on Windows, `.venv/bin/codeproof` on macOS/Linux) or available on `PATH`.
- Node.js & npm (for compiling the extension).

## Build & Install

```bash
cd vscode-extension
npm install
npm run compile
```

Optional VSIX packaging:

```bash
npx @vscode/vsce package --allow-missing-repository
code --install-extension codeproof-vscode-1.2.0.vsix
```

To debug in VS Code, open `vscode-extension/` and press `F5` to launch an Extension Development Host.

## Settings (`codeproof.*`)

| Setting | Default | Description |
| :--- | :--- | :--- |
| `codeproof.executablePath` | `""` | Explicit path to `codeproof`. When empty, auto-detects workspace `.venv/Scripts/codeproof.exe`, `.venv/bin/codeproof`, or `codeproof` on `PATH`. |
| `codeproof.includeDirs` | `[]` | Extra local header directories passed as repeatable `-I` flags on C scans. |
| `codeproof.compileCheck` | `true` | Runs `--compile-check` on C scans (`UNAVAILABLE` is handled gracefully without error popups when no compiler is installed). |
| `codeproof.scanOnSave` | `true` | Automatically scans `.c` and `.py` files on save. |

## Commands
- **`CodeProof: Scan Current File`** (`codeproof.scanFile`) — runs `-f <file> --no-prompt --json <tmp> --skip-dynamic` (plus `--compile-check` and `-I` for C).
- **`CodeProof: Scan Workspace`** (`codeproof.scanWorkspace`) — runs `--dir <root> --lang auto --no-prompt --json <tmp> --skip-dynamic`.
- **`CodeProof: Apply Patch Preview`** (`codeproof.applyFix`) — runs `-f <file> --no-prompt --repaired-out <tmp> --skip-dynamic`, opens a `vscode.diff` preview, and applies only after explicit confirmation.

## Diagnostics, Hover & Quick Fix
- **Diagnostics:** `Error` for `COMPILE_FAILED`, `Warning` for `SKIPPED`/unverified, `Information` for `VERIFIED` repairable sinks.
- **Hover:** Shows CWE ID, enclosing function, `slice_lines`, `smt_assertion`, `verifier_summary`, `compile_status` (when present), and fenced `patch_preview`.
- **Quick Fix:** Offered on `VERIFIED` lines with a `patch_preview`; invokes `codeproof.applyFix` for safe multi-line/header-injecting diffs.
- All temporary JSON/diff/repaired files are written under OS temp (`os.tmpdir()`) and cleaned up in `finally`.
