const path = require("path");
const vscode = require("vscode");

const INTERACTIVE_TASK_LABEL = "CodeProof: Run on Active File (Interactive)";
const AUTO_APPROVE_TASK_LABEL = "CodeProof: Run on Active File (Auto-Approve -y)";

async function runCodeProofTask(taskLabel, autoApprove = false) {
  const editor = vscode.window.activeTextEditor;
  if (!editor || editor.document.uri.scheme !== "file") {
    vscode.window.showWarningMessage("CodeProof: Open a saved local file in the editor first.");
    return;
  }

  if (editor.document.isDirty) {
    const saved = await editor.document.save();
    if (!saved) {
      vscode.window.showWarningMessage("CodeProof: Save cancelled; running against last saved version.");
    }
  }

  const tasks = await vscode.tasks.fetchTasks();
  const matched = tasks.find((t) => t.name === taskLabel);
  if (matched) {
    await vscode.tasks.executeTask(matched);
    return;
  }

  // Fallback execution if tasks.json is outside the current workspace folder
  const filePath = editor.document.uri.fsPath;
  const workspaceFolder =
    vscode.workspace.getWorkspaceFolder(editor.document.uri) ||
    (vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0]);
  const rootDir = workspaceFolder ? workspaceFolder.uri.fsPath : path.dirname(filePath);
  const pythonBin = path.join(rootDir, ".venv", "Scripts", "python.exe");

  const args = ["-m", "cli.main", "-f", filePath, "--save-fixed", "--skip-dynamic"];
  if (autoApprove) {
    args.push("-y");
  }

  const fallbackTask = new vscode.Task(
    { type: "codeproof", task: taskLabel },
    workspaceFolder || vscode.TaskScope.Workspace,
    taskLabel,
    "CodeProof",
    new vscode.ProcessExecution(pythonBin, args, { cwd: rootDir })
  );
  await vscode.tasks.executeTask(fallbackTask);
}

function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand("codeproof.runActiveFile", () =>
      runCodeProofTask(INTERACTIVE_TASK_LABEL, false)
    ),
    vscode.commands.registerCommand("codeproof.runActiveFileAutoApprove", () =>
      runCodeProofTask(AUTO_APPROVE_TASK_LABEL, true)
    )
  );
}

function deactivate() {}

module.exports = {
  activate,
  deactivate,
};
