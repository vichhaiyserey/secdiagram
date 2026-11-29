"""Exercise the installed minimal runtime and offline Studio launcher in Linux CI."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import tempfile
import threading
from pathlib import Path

from secdiagram_core import studio
from secdiagram_core.config import SecdiagramConfig
from secdiagram_core.diagram_edit import DiagramOverrides, save_overrides
from secdiagram_core.server import create_server


def verify_studio_svg(project: Path) -> None:
    (project / "sample.py").write_text("def review():\n    return 1\n", encoding="utf-8")
    config = SecdiagramConfig()
    config.server.host = "127.0.0.1"
    config.server.port = 0
    config.server.insecure_no_auth = True
    server = create_server(project, config)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    try:
        graph = server.platform_state.get_analysis().graph
        function = next(node for node in graph.nodes.values() if node.kind == "function")
        save_overrides(project, DiagramOverrides(renames={function.id: "Review <label> & evidence"}))
        thread.start()
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        subprocess.run(
            ["node", str(Path(__file__).with_name("verify_studio_svg.cjs")), origin],
            check=True, timeout=90,
        )
    finally:
        if thread.is_alive():
            server.shutdown()
            thread.join(timeout=5)
        server.server_close()


def main() -> None:
    getuid = getattr(os, "getuid", None)
    if getuid is None or getuid() != 10001:
        raise RuntimeError("container must run as secdiagram (UID 10001)")
    bootstrap = ("pip", "ensurepip", "setuptools")
    present = [name for name in bootstrap if importlib.util.find_spec(name) is not None]
    if present:
        raise RuntimeError(f"build-only packages remain in runtime: {present}")
    with tempfile.TemporaryDirectory(prefix="secdiagram-runtime-") as tmp:
        root = Path(tmp)
        project = root / "project"
        project.mkdir()
        home = root / "studio"
        result = studio.install(studio.InstallOptions(home=home, project_root=project))
        if not result.venv_created or result.manifest["source_checkout"]:
            raise RuntimeError("Studio must create a private environment for a package install")
        if not studio.status(home)["healthy"]:
            raise RuntimeError("installed Studio failed health verification")
        probe = subprocess.run(
            [str(home / studio.VENV_DIRNAME / "bin/python"), "-I", "-c",
             "import importlib.util,json; print(json.dumps({name: importlib.util.find_spec(name) is not None for name in ('pip','setuptools')}))"],
            check=True, capture_output=True, text=True, timeout=30,
        )
        if json.loads(probe.stdout) != {"pip": False, "setuptools": False}:
            raise RuntimeError("private Studio environment restored bootstrap packages")
        launcher = subprocess.run(
            [str(home / "bin/secdiagram-studio"), "--help"],
            check=True, capture_output=True, text=True, timeout=30, cwd=project,
        )
        if "usage: secdiagram-server " not in launcher.stdout or "--scan-root" not in launcher.stdout:
            raise RuntimeError("generated launcher did not reach the server CLI")
        verify_studio_svg(project)
    print("Verified UID 10001, offline Studio installation, and sandboxed Chromium SVG rendering")


if __name__ == "__main__":
    main()
