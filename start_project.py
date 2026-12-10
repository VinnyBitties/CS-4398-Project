#!/usr/bin/env python3
"""Start Sentinel and its configured local behavioral ML service."""
from __future__ import annotations

from contextlib import ExitStack
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path


ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"


def command_for(name: str) -> list[str] | None:
    executable = shutil.which(name)
    if executable:
        return [executable]
    if os.name == "nt" and name == "npm":
        executable = shutil.which("npm.cmd")
        if executable:
            return [executable]
    return None


def healthy(url: str, marker: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=1) as response:
            body = json.load(response)
            return response.status == 200 and body.get("status") == "ok" and marker in body
    except (OSError, ValueError, AttributeError):
        return False


def stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def start_service(stack, command, name, health_url, marker):
    process = subprocess.Popen(command, cwd=BACKEND)
    stack.callback(stop, process)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and process.poll() is None:
        if healthy(health_url, marker):
            return process
        time.sleep(0.25)
    raise RuntimeError(f"{name} did not become healthy at {health_url}. Check the service output above.")


def ensure_office_analysis_support(python: str) -> None:
    """Install oletools into the same Python environment used by the analyzer."""
    available = subprocess.run(
        [python, "-c", "import oletools"], cwd=BACKEND,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if available.returncode == 0:
        return

    requirements = BACKEND / "scripts" / "requirements-content.txt"
    print("Installing Office macro-analysis dependencies...", flush=True)
    result = subprocess.run(
        [python, "-m", "pip", "install", "-r", str(requirements)], cwd=BACKEND
    )
    if result.returncode:
        raise RuntimeError("Could not install Office macro-analysis dependencies.")


def main() -> int:
    node = command_for("node")
    npm = command_for("npm")
    if not node or not npm:
        print("Node.js and npm are required. Install Node.js 22 LTS, then run this file again.", file=sys.stderr)
        return 1

    if not (BACKEND / "node_modules").is_dir():
        print("Installing backend dependencies...")
        result = subprocess.run(npm + ["install"], cwd=BACKEND)
        if result.returncode:
            return result.returncode

    try:
        # Read the same dotenv and environment settings as the backend.
        settings = subprocess.check_output(node + ["-e", """
            const config = require('./src/config');
            console.log(JSON.stringify({
              port: config.port, python: config.pythonPath,
              behavioralUrl: config.sandboxUrl && config.behavioralMlUrl,
            }));
        """], cwd=BACKEND, text=True)
        config = json.loads(settings)
        ensure_office_analysis_support(config["python"])
        site_url = f"http://localhost:{config['port']}/"
        backend_health = f"{site_url}api/health"
        behavioral_url = urllib.parse.urlsplit(config["behavioralUrl"])
        with ExitStack() as services:
            running = []
            if behavioral_url.scheme == "http" and behavioral_url.hostname in {"localhost", "127.0.0.1", "::1"}:
                health_url = behavioral_url._replace(path="/health", query="", fragment="").geturl()
                if not healthy(health_url, "models"):
                    python = config["python"]
                    if not Path(python).is_absolute() and ("/" in python or "\\" in python):
                        python = str((BACKEND / python).resolve())
                    print(f"Starting behavioral ML at {health_url}", flush=True)
                    running.append(start_service(services, [
                        python, str(ROOT / "ML" / "predict.py"), "--serve", "--host",
                        behavioral_url.hostname, "--port", str(behavioral_url.port or 80),
                    ], "Behavioral ML", health_url, "models"))

            if not healthy(backend_health, "service"):
                running.append(start_service(services, node + ["src/server.js"], "Sentinel", backend_health, "service"))
            print(f"Sentinel is running at {site_url}", flush=True)
            webbrowser.open(site_url)
            while running and all(process.poll() is None for process in running):
                time.sleep(0.25)
            return next((process.returncode or 1 for process in running if process.returncode is not None), 0)
    except KeyboardInterrupt:
        print("\nStopped launcher-managed services.")
        return 0
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
