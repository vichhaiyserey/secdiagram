import * as path from "path";
import * as vscode from "vscode";
import { resolvePythonRuntime } from "./python";
import { getResourceLimits, limitArgs, loadSarifDiagnostics, runSecdiagramCli } from "./runner";

function getWorkspaceRoot(): string | null {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || folders.length === 0) {
    vscode.window.showErrorMessage("secdiagram: Open a workspace folder first.");
    return null;
  }
  return folders[0].uri.fsPath;
}

function getCommonScanConfig(workspaceRoot: string): {
  outDir: string;
  excludeArgs: string[];
  pythonPath: string;
} {
  const cfg = vscode.workspace.getConfiguration("secdiagram");
  const rawOut = cfg.get<string>("outputDir", ".secdiagram").trim() || ".secdiagram";
  const outDir = path.isAbsolute(rawOut) ? rawOut : path.join(workspaceRoot, rawOut);
  const excludes = cfg.get<string[]>("exclude", []);
  const excludeArgs: string[] = [];
  for (const pattern of excludes) {
    if (pattern.trim()) {
      excludeArgs.push("--exclude", pattern.trim());
    }
  }
  const pythonPath = cfg.get<string>("pythonPath", "");
  return { outDir, excludeArgs, pythonPath };
}

export function activate(context: vscode.ExtensionContext): void {
  const output = vscode.window.createOutputChannel("secdiagram");
  const diagnostics = vscode.languages.createDiagnosticCollection("secdiagram");
  context.subscriptions.push(output, diagnostics);

  async function runAnalyze(highLevel: boolean, withExternal: boolean): Promise<void> {
    const root = getWorkspaceRoot();
    if (!root) {
      return;
    }
    const { outDir, excludeArgs, pythonPath } = getCommonScanConfig(root);

    if (withExternal) {
      const choice = await vscode.window.showWarningMessage(
        "secdiagram will run 'trivy fs --scanners vuln' on your workspace and download the CISA KEV JSON catalog over HTTPS into .secdiagram/scans/. Proceed?",
        { modal: true },
        "Proceed"
      );
      if (choice !== "Proceed") {
        return;
      }
    }

    await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: withExternal
          ? "secdiagram: Running Full Scan (Trivy + KEV)..."
          : highLevel
          ? "secdiagram: Analyzing High-Level Architecture..."
          : "secdiagram: Analyzing Workspace...",
        cancellable: false,
      },
      async () => {
        try {
          const runtime = await resolvePythonRuntime(pythonPath, root);
          const limits = getResourceLimits();
          const args = [
            "--dir",
            root,
            "--out",
            outDir,
            "--format",
            highLevel ? "json,sarif,md,mermaid,html" : "json,sarif,md,mermaid",
            "--output",
            "json",
            ...limitArgs(limits),
            ...excludeArgs,
          ];
          if (highLevel) {
            args.push("--high-level");
          } else {
            args.push("--offline");
          }
          if (withExternal) {
            args.push("--run-trivy", "--fetch-kev", "--yes", "--security-report", "both");
          }

          const res = await runSecdiagramCli(runtime, args, root);
          if (res.stderr) {
            output.appendLine(res.stderr.trim());
          }
          if (res.exitCode !== 0 && res.exitCode !== 2) {
            vscode.window.showErrorMessage(
              `secdiagram failed (exit ${res.exitCode}). See 'secdiagram' output channel.`
            );
            output.show(true);
            return;
          }

          const sarifPath = path.join(outDir, "security.sarif");
          const diagCount = loadSarifDiagnostics(sarifPath, root, diagnostics);
          const archPath = path.join(outDir, "ARCHITECTURE.md");
          const action = await vscode.window.showInformationMessage(
            `secdiagram complete (${diagCount} SARIF finding(s) in Problems).`,
            "Open ARCHITECTURE.md"
          );
          if (action === "Open ARCHITECTURE.md") {
            const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(archPath));
            await vscode.window.showTextDocument(doc);
          }
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          vscode.window.showErrorMessage(`secdiagram: ${message}`);
        }
      }
    );
  }

  context.subscriptions.push(
    vscode.commands.registerCommand("secdiagram.analyzeWorkspace", () => runAnalyze(false, false)),
    vscode.commands.registerCommand("secdiagram.analyzeHighLevel", () => runAnalyze(true, false)),
    vscode.commands.registerCommand("secdiagram.fullScanWithExternal", () => runAnalyze(true, true)),
    vscode.commands.registerCommand("secdiagram.audit", async () => {
      const root = getWorkspaceRoot();
      if (!root) {
        return;
      }
      const { outDir, pythonPath } = getCommonScanConfig(root);
      try {
        const runtime = await resolvePythonRuntime(pythonPath, root);
        const res = await runSecdiagramCli(
          runtime,
          ["audit", root, "--offline", "--json", path.join(outDir, "audit.json")],
          root
        );
        output.appendLine(res.stdout);
        if (res.stderr) {
          output.appendLine(res.stderr);
        }
        output.show(true);
        if (res.exitCode === 0) {
          vscode.window.showInformationMessage("secdiagram audit: PASS");
        } else {
          vscode.window.showWarningMessage(
            `secdiagram audit: policy violation or error (exit ${res.exitCode}). See Output.`
          );
        }
      } catch (err) {
        vscode.window.showErrorMessage(`secdiagram: ${err instanceof Error ? err.message : String(err)}`);
      }
    }),
    vscode.commands.registerCommand("secdiagram.doctor", async () => {
      const root = getWorkspaceRoot();
      if (!root) {
        return;
      }
      const { outDir, pythonPath } = getCommonScanConfig(root);
      try {
        const runtime = await resolvePythonRuntime(pythonPath, root);
        const res = await runSecdiagramCli(
          runtime,
          ["doctor", root, "--out", outDir, "--json"],
          root
        );
        output.appendLine(res.stdout);
        if (res.stderr) {
          output.appendLine(res.stderr);
        }
        output.show(true);
        if (res.exitCode === 0) {
          vscode.window.showInformationMessage(`secdiagram doctor: OK (Python ${runtime.version})`);
        } else {
          vscode.window.showWarningMessage("secdiagram doctor: blocking issue(s) found. See Output.");
        }
      } catch (err) {
        vscode.window.showErrorMessage(`secdiagram: ${err instanceof Error ? err.message : String(err)}`);
      }
    }),
    vscode.commands.registerCommand("secdiagram.exportSchema", async () => {
      const root = getWorkspaceRoot();
      if (!root) {
        return;
      }
      const { outDir, pythonPath } = getCommonScanConfig(root);
      try {
        const runtime = await resolvePythonRuntime(pythonPath, root);
        const schemaDir = path.join(outDir, "schemas");
        const res = await runSecdiagramCli(
          runtime,
          ["schema", "--out", schemaDir, "--json"],
          root
        );
        output.appendLine(res.stdout);
        output.show(true);
        if (res.exitCode === 0) {
          vscode.window.showInformationMessage(`secdiagram schemas exported to ${schemaDir}`);
        } else {
          vscode.window.showErrorMessage("secdiagram schema export failed. See Output.");
        }
      } catch (err) {
        vscode.window.showErrorMessage(`secdiagram: ${err instanceof Error ? err.message : String(err)}`);
      }
    })
  );
}

export function deactivate(): void {}
