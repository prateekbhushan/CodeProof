import { spawn } from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as vscode from "vscode";

interface CodeProofSink {
  file: string;
  function: string;
  sink: string;
  cwe: string;
  original_line: number | null;
  working_line: number | null;
  status: string;
  slice_lines: number;
  smt_assertion: string;
  verifier_summary: string;
  patch_preview: string;
}

interface CodeProofFileEntry {
  file: string;
  source_path: string;
  fixed_output_path: string | null;
  diff_output_path: string | null;
  success: boolean;
  total_detected: number;
  verified_count: number;
  skipped_count: number;
  remaining_findings: number;
  syntax_valid: boolean;
  compile_status?: string;
}

interface CodeProofJsonReport {
  schema_version: string;
  mode: string;
  target: string;
  directory: string | null;
  out_dir: string | null;
  include_dirs: string[];
  success: boolean;
  skip_dynamic: boolean;
  compile_status?: string;
  summary: {
    files_scanned: number;
    files_repaired: number;
    files_clean: number;
    total_detected: number;
    verified_count: number;
    skipped_count: number;
    remaining_findings: number;
    syntax_valid: boolean;
    compile_status?: string;
    compile_passed_count?: number;
    compile_failed_count?: number;
    compile_unavailable_count?: number;
  };
  files: CodeProofFileEntry[];
  sinks: CodeProofSink[];
}

interface CachedSink {
  sink: CodeProofSink;
  compileStatus?: string;
  languageId: "c" | "python";
  zeroBasedLine: number;
}

interface SpawnResult {
  code: number | null;
  stdout: string;
  stderr: string;
  spawnError?: Error;
}

const SUPPORTED_EXTENSIONS = new Set([".c", ".py"]);
const sinkCache = new Map<string, CachedSink[]>();

let outputChannel: vscode.OutputChannel;
let diagnosticCollection: vscode.DiagnosticCollection;
let statusBarItem: vscode.StatusBarItem;

function normalizeUriKey(uri: vscode.Uri): string {
  return process.platform === "win32" ? uri.fsPath.toLowerCase() : uri.fsPath;
}

function getConfig(): vscode.WorkspaceConfiguration {
  return vscode.workspace.getConfiguration("codeproof");
}

function resolveExecutable(workspaceFolder?: vscode.WorkspaceFolder): string {
  const configured = (getConfig().get<string>("executablePath") || "").trim();
  if (configured) {
    return configured;
  }

  const candidateRoots: string[] = [];
  if (workspaceFolder) {
    candidateRoots.push(workspaceFolder.uri.fsPath);
  }
  for (const wf of vscode.workspace.workspaceFolders || []) {
    if (!candidateRoots.includes(wf.uri.fsPath)) {
      candidateRoots.push(wf.uri.fsPath);
    }
  }

  for (const root of candidateRoots) {
    const relCandidates =
      process.platform === "win32"
        ? [path.join(".venv", "Scripts", "codeproof.exe"), path.join(".venv", "Scripts", "codeproof")]
        : [path.join(".venv", "bin", "codeproof")];
    for (const rel of relCandidates) {
      const fullPath = path.join(root, rel);
      if (fs.existsSync(fullPath)) {
        return fullPath;
      }
    }
  }

  return "codeproof";
}

function buildTempPath(prefix: string, ext: string): string {
  const nonce = `${process.pid}_${Date.now()}_${Math.random().toString(16).slice(2, 10)}`;
  return path.join(os.tmpdir(), `${prefix}_${nonce}${ext}`);
}

function safeUnlink(filePath: string): void {
  try {
    if (filePath && fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  } catch {
    // Best-effort temp file cleanup
  }
}

function safeRmDir(dirPath: string): void {
  try {
    if (dirPath && fs.existsSync(dirPath)) {
      fs.rmSync(dirPath, { recursive: true, force: true });
    }
  } catch {
    // Best-effort temp directory cleanup
  }
}

function runCodeProof(
  executable: string,
  args: string[],
  cwd?: string
): Promise<SpawnResult> {
  return new Promise((resolve) => {
    outputChannel.appendLine(`[exec] ${executable} ${args.join(" ")}`);
    let stdout = "";
    let stderr = "";
    let finished = false;

    const child = spawn(executable, args, {
      cwd,
      shell: false,
      windowsHide: true,
      env: {
        ...process.env,
        PYTHONUTF8: "1",
        PYTHONIOENCODING: "utf-8",
      },
    });

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");

    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk: string) => {
      stderr += chunk;
    });
    child.on("error", (err: Error) => {
      if (finished) {
        return;
      }
      finished = true;
      resolve({ code: null, stdout, stderr, spawnError: err });
    });
    child.on("close", (code: number | null) => {
      if (finished) {
        return;
      }
      finished = true;
      resolve({ code, stdout, stderr });
    });
  });
}

function mapSeverity(status: string): vscode.DiagnosticSeverity {
  const upper = (status || "").toUpperCase();
  if (upper === "COMPILE_FAILED") {
    return vscode.DiagnosticSeverity.Error;
  }
  if (upper === "VERIFIED") {
    return vscode.DiagnosticSeverity.Information;
  }
  return vscode.DiagnosticSeverity.Warning;
}

function clampLine(rawLine: number | null, docLineCount?: number): number {
  const zeroBased = typeof rawLine === "number" && Number.isFinite(rawLine) ? Math.max(0, rawLine - 1) : 0;
  if (typeof docLineCount === "number" && docLineCount > 0) {
    return Math.min(zeroBased, docLineCount - 1);
  }
  return zeroBased;
}

function buildDiagnostic(
  cached: CachedSink,
  doc?: vscode.TextDocument
): vscode.Diagnostic {
  const { sink, zeroBasedLine } = cached;
  let range: vscode.Range;
  if (doc && zeroBasedLine < doc.lineCount) {
    const lineText = doc.lineAt(zeroBasedLine);
    const startCol = lineText.firstNonWhitespaceCharacterIndex;
    const endCol = Math.max(startCol + 1, lineText.text.length);
    range = new vscode.Range(zeroBasedLine, startCol, zeroBasedLine, endCol);
  } else {
    range = new vscode.Range(zeroBasedLine, 0, zeroBasedLine, 120);
  }

  const label = sink.sink || "sink";
  const cwe = sink.cwe || "UNKNOWN";
  const status = sink.status || "SKIPPED";
  const summary = sink.verifier_summary ? ` | ${sink.verifier_summary}` : "";
  const message = `${cwe} (${label}) [${status}]${summary}`;

  const diag = new vscode.Diagnostic(range, message, mapSeverity(status));
  diag.source = "CodeProof";
  diag.code = cwe;
  return diag;
}

function buildIncludeArgs(baseDir?: string): string[] {
  const rawDirs = getConfig().get<string[]>("includeDirs") || [];
  const args: string[] = [];
  for (const raw of rawDirs) {
    const trimmed = (raw || "").trim();
    if (!trimmed) {
      continue;
    }
    const resolved = path.isAbsolute(trimmed) || !baseDir ? trimmed : path.resolve(baseDir, trimmed);
    args.push("-I", resolved);
  }
  return args;
}

function languageIdForPath(filePath: string): "c" | "python" {
  return path.extname(filePath).toLowerCase() === ".py" ? "python" : "c";
}

function readJsonReport(jsonPath: string): CodeProofJsonReport | null {
  try {
    if (!fs.existsSync(jsonPath)) {
      return null;
    }
    const text = fs.readFileSync(jsonPath, "utf8");
    return JSON.parse(text) as CodeProofJsonReport;
  } catch (err) {
    outputChannel.appendLine(`[error] Failed to parse CodeProof JSON report: ${String(err)}`);
    return null;
  }
}

async function scanFileUri(uri: vscode.Uri, showNotifications: boolean): Promise<void> {
  const filePath = uri.fsPath;
  const ext = path.extname(filePath).toLowerCase();
  if (!SUPPORTED_EXTENSIONS.has(ext)) {
    return;
  }

  const wf = vscode.workspace.getWorkspaceFolder(uri);
  const exe = resolveExecutable(wf);
  const isC = ext === ".c";
  const compileCheck = isC && Boolean(getConfig().get<boolean>("compileCheck", true));

  const tmpJson = buildTempPath("codeproof_scan", ".json");
  const tmpDiff = buildTempPath("codeproof_scan", ".diff");

  const args: string[] = [
    "-f",
    filePath,
    "-o",
    tmpDiff,
    "--no-prompt",
    "--json",
    tmpJson,
    "--skip-dynamic",
  ];
  if (isC) {
    args.push(...buildIncludeArgs(wf ? wf.uri.fsPath : path.dirname(filePath)));
    if (compileCheck) {
      args.push("--compile-check");
    }
  }

  statusBarItem.text = "$(sync~spin) CodeProof: Scanning...";
  statusBarItem.show();

  try {
    const res = await runCodeProof(exe, args, wf?.uri.fsPath);
    if (res.spawnError) {
      outputChannel.appendLine(`[error] Spawn failed: ${res.spawnError.message}`);
      statusBarItem.text = "$(warning) CodeProof: Not Found";
      if (showNotifications) {
        vscode.window.showErrorMessage(
          `CodeProof CLI not found (${exe}). Configure "codeproof.executablePath" or install in .venv.`
        );
      }
      return;
    }

    const report = readJsonReport(tmpJson);
    if (!report) {
      outputChannel.appendLine(`[error] No JSON report emitted (exit=${res.code}). ${res.stderr}`);
      statusBarItem.text = "$(error) CodeProof: Error";
      if (showNotifications) {
        vscode.window.showErrorMessage("CodeProof scan did not produce a valid JSON report. See Output > CodeProof.");
      }
      return;
    }

    const openDoc = vscode.workspace.textDocuments.find((d) => normalizeUriKey(d.uri) === normalizeUriKey(uri));
    const compileStatus = report.compile_status || report.files?.[0]?.compile_status;
    const langId = languageIdForPath(filePath);

    const cachedList: CachedSink[] = (report.sinks || []).map((sink) => ({
      sink,
      compileStatus,
      languageId: langId,
      zeroBasedLine: clampLine(sink.original_line, openDoc?.lineCount),
    }));

    sinkCache.set(normalizeUriKey(uri), cachedList);
    diagnosticCollection.set(
      uri,
      cachedList.map((entry) => buildDiagnostic(entry, openDoc))
    );

    const det = report.summary?.total_detected ?? cachedList.length;
    const ver = report.summary?.verified_count ?? 0;
    const skip = report.summary?.skipped_count ?? 0;
    const ccNote = compileStatus === "UNAVAILABLE" ? " (compiler unavailable)" : compileStatus ? ` (${compileStatus})` : "";
    statusBarItem.text = `$(shield) CodeProof: ${det} (${ver} fixable)`;
    outputChannel.appendLine(`[ok] Scanned ${path.basename(filePath)}: detected=${det}, verified=${ver}, skipped=${skip}${ccNote}`);

    if (showNotifications) {
      if (compileStatus === "COMPILE_FAILED") {
        vscode.window.showWarningMessage(`CodeProof: ${path.basename(filePath)} reported COMPILE_FAILED. Check Diagnostics and Output > CodeProof.`);
      } else {
        vscode.window.showInformationMessage(`CodeProof: ${det} finding(s) in ${path.basename(filePath)} (${ver} verified fixable, ${skip} skipped)${ccNote}.`);
      }
    }
  } finally {
    safeUnlink(tmpJson);
    safeUnlink(tmpDiff);
  }
}

async function scanWorkspace(): Promise<void> {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || folders.length === 0) {
    vscode.window.showInformationMessage("CodeProof: Open a workspace folder first.");
    return;
  }

  const rootFolder = folders[0];
  const rootPath = rootFolder.uri.fsPath;
  const exe = resolveExecutable(rootFolder);
  const compileCheck = Boolean(getConfig().get<boolean>("compileCheck", true));

  const tmpJson = buildTempPath("codeproof_ws", ".json");
  const tmpOutDir = buildTempPath("codeproof_ws_out", "");

  const args: string[] = [
    "--dir",
    rootPath,
    "--out-dir",
    tmpOutDir,
    "--lang",
    "auto",
    "--no-prompt",
    "--json",
    tmpJson,
    "--skip-dynamic",
    ...buildIncludeArgs(rootPath),
  ];
  if (compileCheck) {
    args.push("--compile-check");
  }

  statusBarItem.text = "$(sync~spin) CodeProof: Scanning workspace...";
  statusBarItem.show();

  try {
    const res = await runCodeProof(exe, args, rootPath);
    if (res.spawnError) {
      outputChannel.appendLine(`[error] Workspace scan spawn failed: ${res.spawnError.message}`);
      statusBarItem.text = "$(warning) CodeProof: Not Found";
      vscode.window.showErrorMessage(`CodeProof CLI not found (${exe}). Configure "codeproof.executablePath".`);
      return;
    }

    const report = readJsonReport(tmpJson);
    if (!report) {
      outputChannel.appendLine(`[error] Workspace scan produced no JSON report (exit=${res.code}). ${res.stderr}`);
      statusBarItem.text = "$(error) CodeProof: Error";
      vscode.window.showErrorMessage("CodeProof workspace scan failed. See Output > CodeProof.");
      return;
    }

    // Clear previous diagnostics inside this workspace
    const rootNorm = process.platform === "win32" ? rootPath.toLowerCase() : rootPath;
    for (const [key] of sinkCache) {
      if (key.startsWith(rootNorm)) {
        sinkCache.delete(key);
        diagnosticCollection.delete(vscode.Uri.file(key));
      }
    }

    const baseDir = report.directory || rootPath;
    const fileCompileMap = new Map<string, string | undefined>();
    const filePathMap = new Map<string, string>();
    for (const fentry of report.files || []) {
      const absPath = fentry.source_path ? path.resolve(fentry.source_path) : path.resolve(baseDir, fentry.file);
      filePathMap.set(fentry.file, absPath);
      fileCompileMap.set(absPath.toLowerCase(), fentry.compile_status);
      diagnosticCollection.set(vscode.Uri.file(absPath), []);
    }

    const grouped = new Map<string, { uri: vscode.Uri; entries: CachedSink[] }>();
    for (const sink of report.sinks || []) {
      const absPath = filePathMap.get(sink.file) || path.resolve(baseDir, sink.file);
      const uri = vscode.Uri.file(absPath);
      const key = normalizeUriKey(uri);
      const openDoc = vscode.workspace.textDocuments.find((d) => normalizeUriKey(d.uri) === key);
      const cached: CachedSink = {
        sink,
        compileStatus: fileCompileMap.get(absPath.toLowerCase()),
        languageId: languageIdForPath(absPath),
        zeroBasedLine: clampLine(sink.original_line, openDoc?.lineCount),
      };
      if (!grouped.has(key)) {
        grouped.set(key, { uri, entries: [] });
      }
      grouped.get(key)!.entries.push(cached);
    }

    for (const [key, group] of grouped) {
      const openDoc = vscode.workspace.textDocuments.find((d) => normalizeUriKey(d.uri) === key);
      sinkCache.set(key, group.entries);
      diagnosticCollection.set(
        group.uri,
        group.entries.map((entry) => buildDiagnostic(entry, openDoc))
      );
    }

    const s = report.summary;
    const unavailNote =
      s.compile_unavailable_count && s.compile_unavailable_count > 0
        ? ` (compiler unavailable for ${s.compile_unavailable_count} file(s))`
        : "";
    statusBarItem.text = `$(shield) CodeProof: ${s.total_detected} (${s.verified_count} fixable)`;
    outputChannel.appendLine(
      `[ok] Workspace scan: files=${s.files_scanned}, detected=${s.total_detected}, verified=${s.verified_count}, skipped=${s.skipped_count}${unavailNote}`
    );
    vscode.window.showInformationMessage(
      `CodeProof Workspace Scan: ${s.files_scanned} file(s), ${s.total_detected} finding(s) (${s.verified_count} fixable, ${s.skipped_count} skipped)${unavailNote}.`
    );
  } finally {
    safeUnlink(tmpJson);
    safeRmDir(tmpOutDir);
  }
}

async function applyPatchPreview(targetUri?: vscode.Uri): Promise<void> {
  const uri = targetUri || vscode.window.activeTextEditor?.document.uri;
  if (!uri) {
    vscode.window.showInformationMessage("CodeProof: Open a C or Python file first.");
    return;
  }

  const filePath = uri.fsPath;
  const ext = path.extname(filePath).toLowerCase();
  if (!SUPPORTED_EXTENSIONS.has(ext)) {
    vscode.window.showInformationMessage("CodeProof: Only .c and .py files are supported.");
    return;
  }

  const wf = vscode.workspace.getWorkspaceFolder(uri);
  const exe = resolveExecutable(wf);
  const isC = ext === ".c";
  const compileCheck = isC && Boolean(getConfig().get<boolean>("compileCheck", true));

  const tmpRepaired = buildTempPath("codeproof_repaired", ext);
  const tmpDiff = buildTempPath("codeproof_apply", ".diff");

  const args: string[] = [
    "-f",
    filePath,
    "-o",
    tmpDiff,
    "--no-prompt",
    "--repaired-out",
    tmpRepaired,
    "--skip-dynamic",
  ];
  if (isC) {
    args.push(...buildIncludeArgs(wf ? wf.uri.fsPath : path.dirname(filePath)));
    if (compileCheck) {
      args.push("--compile-check");
    }
  }

  try {
    const res = await runCodeProof(exe, args, wf?.uri.fsPath);
    if (res.spawnError) {
      vscode.window.showErrorMessage(`CodeProof CLI not found (${exe}). Configure "codeproof.executablePath".`);
      return;
    }

    if (!fs.existsSync(tmpRepaired)) {
      outputChannel.appendLine(`[warn] No repaired output generated (exit=${res.code}). ${res.stderr}`);
      vscode.window.showWarningMessage("CodeProof did not produce a verified repair for this file.");
      return;
    }

    const originalText = fs.readFileSync(filePath, "utf8");
    const repairedText = fs.readFileSync(tmpRepaired, "utf8");
    if (originalText === repairedText) {
      vscode.window.showInformationMessage("CodeProof: No verified changes to apply.");
      return;
    }

    const repairedUri = vscode.Uri.file(tmpRepaired);
    await vscode.commands.executeCommand(
      "vscode.diff",
      uri,
      repairedUri,
      `CodeProof Patch Preview: ${path.basename(filePath)}`
    );

    const choice = await vscode.window.showInformationMessage(
      `Apply CodeProof verified patch to ${path.basename(filePath)}?`,
      { modal: false },
      "Apply Patch",
      "Cancel"
    );

    if (choice === "Apply Patch") {
      const doc = await vscode.workspace.openTextDocument(uri);
      const lastLine = doc.lineCount > 0 ? doc.lineAt(doc.lineCount - 1) : null;
      const fullRange = lastLine
        ? new vscode.Range(0, 0, lastLine.lineNumber, lastLine.text.length)
        : new vscode.Range(0, 0, 0, 0);
      const edit = new vscode.WorkspaceEdit();
      edit.replace(uri, fullRange, repairedText);
      const applied = await vscode.workspace.applyEdit(edit);
      if (applied) {
        await doc.save();
        vscode.window.showInformationMessage(`CodeProof: Applied verified repairs to ${path.basename(filePath)}.`);
        await scanFileUri(uri, false);
      } else {
        vscode.window.showErrorMessage(`CodeProof: Failed to apply edit to ${path.basename(filePath)}.`);
      }
    }
  } finally {
    safeUnlink(tmpDiff);
    safeUnlink(tmpRepaired);
  }
}

class CodeProofHoverProvider implements vscode.HoverProvider {
  provideHover(
    document: vscode.TextDocument,
    position: vscode.Position
  ): vscode.ProviderResult<vscode.Hover> {
    const entries = sinkCache.get(normalizeUriKey(document.uri));
    if (!entries || entries.length === 0) {
      return undefined;
    }

    const matching = entries.filter((e) => e.zeroBasedLine === position.line);
    if (matching.length === 0) {
      return undefined;
    }

    const md = new vscode.MarkdownString();
    md.isTrusted = false;

    matching.forEach((entry, idx) => {
      if (idx > 0) {
        md.appendMarkdown("\n\n---\n\n");
      }
      const s = entry.sink;
      md.appendMarkdown(`### CodeProof: \`${s.cwe || "UNKNOWN"}\` (\`${s.sink || "sink"}\`)\n\n`);
      md.appendMarkdown(`- **Status:** \`${s.status}\`\n`);
      md.appendMarkdown(`- **Function:** \`${s.function || "<global>"}\`\n`);
      md.appendMarkdown(`- **Slice Lines:** \`${s.slice_lines}\`\n`);
      if (entry.compileStatus) {
        md.appendMarkdown(`- **Compile Gate:** \`${entry.compileStatus}\`\n`);
      }
      if (s.verifier_summary) {
        md.appendMarkdown(`- **Verifiers:** ${s.verifier_summary}\n`);
      }
      if (s.smt_assertion) {
        md.appendMarkdown(`- **Proof / Diagnostic:** ${s.smt_assertion}\n`);
      }
      if (s.patch_preview) {
        const fence = s.status === "VERIFIED" ? entry.languageId : "text";
        md.appendMarkdown(`\n\`\`\`${fence}\n${s.patch_preview.trim()}\n\`\`\`\n`);
      }
    });

    return new vscode.Hover(md);
  }
}

class CodeProofCodeActionProvider implements vscode.CodeActionProvider {
  static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  provideCodeActions(
    document: vscode.TextDocument,
    range: vscode.Range
  ): vscode.CodeAction[] {
    const entries = sinkCache.get(normalizeUriKey(document.uri));
    if (!entries || entries.length === 0) {
      return [];
    }

    const actions: vscode.CodeAction[] = [];
    for (const entry of entries) {
      if (entry.sink.status !== "VERIFIED" || !entry.sink.patch_preview.trim()) {
        continue;
      }
      if (entry.zeroBasedLine < range.start.line || entry.zeroBasedLine > range.end.line) {
        continue;
      }
      const action = new vscode.CodeAction(
        `CodeProof: Apply verified fix (${entry.sink.cwe})`,
        vscode.CodeActionKind.QuickFix
      );
      action.command = {
        command: "codeproof.applyFix",
        title: "CodeProof: Apply Patch Preview",
        arguments: [document.uri],
      };
      action.isPreferred = true;
      actions.push(action);
      break;
    }

    return actions;
  }
}

export function activate(context: vscode.ExtensionContext): void {
  outputChannel = vscode.window.createOutputChannel("CodeProof");
  diagnosticCollection = vscode.languages.createDiagnosticCollection("codeproof");
  statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBarItem.command = "codeproof.scanFile";

  const selector: vscode.DocumentSelector = [
    { language: "c", scheme: "file" },
    { language: "python", scheme: "file" },
  ];

  context.subscriptions.push(
    outputChannel,
    diagnosticCollection,
    statusBarItem,
    vscode.languages.registerHoverProvider(selector, new CodeProofHoverProvider()),
    vscode.languages.registerCodeActionsProvider(selector, new CodeProofCodeActionProvider(), {
      providedCodeActionKinds: CodeProofCodeActionProvider.providedCodeActionKinds,
    }),
    vscode.commands.registerCommand("codeproof.scanFile", async () => {
      const active = vscode.window.activeTextEditor;
      if (!active) {
        vscode.window.showInformationMessage("CodeProof: Open a C or Python file to scan.");
        return;
      }
      await scanFileUri(active.document.uri, true);
    }),
    vscode.commands.registerCommand("codeproof.scanWorkspace", async () => {
      await scanWorkspace();
    }),
    vscode.commands.registerCommand("codeproof.applyFix", async (targetUri?: vscode.Uri) => {
      await applyPatchPreview(targetUri);
    }),
    vscode.workspace.onDidSaveTextDocument(async (doc) => {
      if (!getConfig().get<boolean>("scanOnSave", true)) {
        return;
      }
      if (doc.uri.scheme !== "file") {
        return;
      }
      const ext = path.extname(doc.uri.fsPath).toLowerCase();
      if (SUPPORTED_EXTENSIONS.has(ext)) {
        await scanFileUri(doc.uri, false);
      }
    }),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      const key = normalizeUriKey(doc.uri);
      // Keep workspace scan diagnostics visible until explicitly cleared or re-scanned
      if (!sinkCache.has(key)) {
        diagnosticCollection.delete(doc.uri);
      }
    })
  );
}

export function deactivate(): void {
  sinkCache.clear();
}
