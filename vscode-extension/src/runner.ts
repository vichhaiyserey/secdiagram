import { execFile } from "child_process";
import * as fs from "fs";
import * as path from "path";
import * as vscode from "vscode";
import { PythonRuntime } from "./python";

export interface CliResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface ResourceLimitsConfig {
  maxFiles: number;
  maxFileBytes: number;
  maxTotalBytes: number;
  scanTimeout: number;
  maxMemoryMb: number;
  maxOutputBytes: number;
}

export function getResourceLimits(): ResourceLimitsConfig {
  const cfg = vscode.workspace.getConfiguration("secdiagram");
  return {
    maxFiles: cfg.get<number>("maxFiles", 10000),
    maxFileBytes: cfg.get<number>("maxFileBytes", 2097152),
    maxTotalBytes: cfg.get<number>("maxTotalBytes", 67108864),
    scanTimeout: cfg.get<number>("scanTimeout", 300),
    maxMemoryMb: cfg.get<number>("maxMemoryMb", 1024),
    maxOutputBytes: cfg.get<number>("maxOutputBytes", 67108864),
  };
}

export function limitArgs(limits: ResourceLimitsConfig): string[] {
  return [
    "--max-files",
    String(limits.maxFiles),
    "--max-file-bytes",
    String(limits.maxFileBytes),
    "--max-total-bytes",
    String(limits.maxTotalBytes),
    "--scan-timeout",
    String(limits.scanTimeout),
    "--max-memory-mb",
    String(limits.maxMemoryMb),
    "--max-output-bytes",
    String(limits.maxOutputBytes),
  ];
}

export function runSecdiagramCli(
  runtime: PythonRuntime,
  args: string[],
  cwd: string,
  extraEnv?: Record<string, string>
): Promise<CliResult> {
  return new Promise((resolve) => {
    execFile(
      runtime.command,
      [...runtime.baseArgs, "-m", "secdiagram_core.cli", ...args],
      {
        cwd,
        windowsHide: true,
        maxBuffer: 16 * 1024 * 1024,
        env: {
          ...process.env,
          SECDIAGRAM_PACKAGED: "1",
          ...(extraEnv ?? {}),
        },
      },
      (error, stdout, stderr) => {
        const exitCode =
          error && typeof (error as { code?: unknown }).code === "number"
            ? ((error as { code: number }).code ?? 1)
            : error
            ? 1
            : 0;
        resolve({ exitCode, stdout, stderr });
      }
    );
  });
}

interface SarifFile {
  runs?: Array<{
    results?: Array<{
      ruleId?: string;
      level?: string;
      message?: { text?: string };
      locations?: Array<{
        physicalLocation?: {
          artifactLocation?: { uri?: string };
          region?: { startLine?: number; startColumn?: number };
        };
      }>;
    }>;
  }>;
}

export function loadSarifDiagnostics(
  sarifPath: string,
  workspaceRoot: string,
  collection: vscode.DiagnosticCollection
): number {
  collection.clear();
  if (!fs.existsSync(sarifPath)) {
    return 0;
  }
  const parsed = JSON.parse(fs.readFileSync(sarifPath, "utf8")) as SarifFile;
  const byUri = new Map<string, vscode.Diagnostic[]>();
  let total = 0;

  for (const run of parsed.runs ?? []) {
    for (const res of run.results ?? []) {
      const phys = res.locations?.[0]?.physicalLocation;
      const relUri = phys?.artifactLocation?.uri;
      if (!relUri) {
        continue;
      }
      const absPath = path.resolve(workspaceRoot, relUri);
      if (!absPath.startsWith(path.resolve(workspaceRoot))) {
        continue;
      }
      const line = Math.max(0, (phys?.region?.startLine ?? 1) - 1);
      const col = Math.max(0, (phys?.region?.startColumn ?? 1) - 1);
      const range = new vscode.Range(line, col, line, col + 1);
      const sev =
        res.level === "error"
          ? vscode.DiagnosticSeverity.Error
          : res.level === "warning"
          ? vscode.DiagnosticSeverity.Warning
          : vscode.DiagnosticSeverity.Information;
      const diag = new vscode.Diagnostic(range, res.message?.text ?? "secdiagram finding", sev);
      diag.source = "secdiagram";
      if (res.ruleId) {
        diag.code = res.ruleId;
      }
      const key = vscode.Uri.file(absPath).toString();
      const list = byUri.get(key) ?? [];
      list.push(diag);
      byUri.set(key, list);
      total += 1;
    }
  }

  for (const [uriStr, diags] of byUri.entries()) {
    collection.set(vscode.Uri.parse(uriStr), diags);
  }
  return total;
}
