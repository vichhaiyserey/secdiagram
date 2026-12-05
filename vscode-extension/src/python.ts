import { execFile } from "child_process";
import * as fs from "fs";
import * as path from "path";
import { promisify } from "util";

const execFileAsync = promisify(execFile);

export interface PythonRuntime {
  command: string;
  baseArgs: string[];
  version: string;
}

const PROBE_SCRIPT = [
  "import json, sys",
  "assert sys.version_info >= (3, 10)",
  "import secdiagram_core",
  "print(json.dumps({'version': sys.version.split()[0]}))",
].join("; ");

async function probeCandidate(
  command: string,
  baseArgs: string[],
  cwd: string
): Promise<PythonRuntime | null> {
  try {
    const { stdout } = await execFileAsync(
      command,
      [...baseArgs, "-c", PROBE_SCRIPT],
      { cwd, timeout: 10_000, windowsHide: true }
    );
    const parsed = JSON.parse(stdout.trim()) as { version?: string };
    if (typeof parsed.version === "string" && parsed.version.length > 0) {
      return { command, baseArgs, version: parsed.version };
    }
  } catch {
    return null;
  }
  return null;
}

export async function resolvePythonRuntime(
  configuredPath: string,
  workspaceRoot: string
): Promise<PythonRuntime> {
  const candidates: Array<{ command: string; baseArgs: string[] }> = [];
  const trimmed = configuredPath.trim();
  if (trimmed) {
    candidates.push({ command: trimmed, baseArgs: [] });
  }

  for (const venvDir of [".venv", "venv"]) {
    const unixPy = path.join(workspaceRoot, venvDir, "bin", "python");
    const winPy = path.join(workspaceRoot, venvDir, "Scripts", "python.exe");
    if (fs.existsSync(winPy)) {
      candidates.push({ command: winPy, baseArgs: [] });
    }
    if (fs.existsSync(unixPy)) {
      candidates.push({ command: unixPy, baseArgs: [] });
    }
  }

  if (process.platform === "win32") {
    candidates.push({ command: "py", baseArgs: ["-3"] });
    candidates.push({ command: "python", baseArgs: [] });
  } else {
    candidates.push({ command: "python3", baseArgs: [] });
    candidates.push({ command: "python", baseArgs: [] });
  }

  for (const candidate of candidates) {
    const result = await probeCandidate(candidate.command, candidate.baseArgs, workspaceRoot);
    if (result) {
      return result;
    }
  }

  throw new Error(
    "No Python 3.10+ interpreter with 'secdiagram' installed was found. " +
      "Install secdiagram ('pip install secdiagram') or set 'secdiagram.pythonPath' in Settings."
  );
}
