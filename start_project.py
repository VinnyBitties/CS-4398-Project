#!/usr/bin/env python3
"""Start Sentinel and its configured local behavioral ML service."""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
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
ML_SERVER = ROOT / "ML" / "predict.py"
ML_REQUIREMENTS = ROOT / "requirements.txt"
ANALYZER_REQUIREMENTS = ROOT / "malware_detection" / "requirements.txt"
ML_VENV = ROOT / "ML" / ".venv-runtime"


def command_for(name: str) -> list[str] | None:
    executable = shutil.which(name)
    if executable:
        return [executable]
    if os.name == "nt" and name == "npm":
        executable = shutil.which("npm.cmd")
        if executable:
            return [executable]
    return None


def ml_python_path() -> Path:
    if os.name == "nt":
        return ML_VENV / "Scripts" / "python.exe"
    return ML_VENV / "bin" / "python"


def prepare_ml_python() -> Path:
    """Create the isolated runtime used by the backend's Python stages and the behavioral ML service."""
    python = ml_python_path()
    if not python.is_file():
        print("Creating the ML Python environment...", flush=True)
        result = subprocess.run([sys.executable, "-m", "venv", str(ML_VENV)], cwd=ROOT)
        if result.returncode:
            raise RuntimeError("Could not create the ML Python environment.")

    imports = subprocess.run(
        [str(python), "-c", "import joblib, numpy, sklearn"], cwd=ROOT,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    # Reinstall whenever requirements.txt changes (e.g. a pinned version after
    # a git pull), not only when a package is missing.
    wanted = hashlib.sha256(ML_REQUIREMENTS.read_bytes()).hexdigest()
    stamp = ML_VENV / ".requirements-sha256"
    current = stamp.read_text().strip() if stamp.is_file() else ""
    if imports.returncode or current != wanted:
        print("Installing ML dependencies...", flush=True)
        result = subprocess.run(
            [str(python), "-m", "pip", "install", "-r", str(ML_REQUIREMENTS)], cwd=ROOT
        )
        if result.returncode:
            raise RuntimeError("Could not install ML dependencies.")
        stamp.write_text(wanted + "\n")
    return python


def ensure_analyzer_support(python: Path) -> None:
    """Install pefile and yara-python for malware_detection/analyze.py."""
    available = subprocess.run(
        [str(python), "-c", "import pefile, yara"], cwd=ROOT,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if available.returncode == 0:
        return
    print("Installing PE analyzer dependencies...", flush=True)
    result = subprocess.run(
        [str(python), "-m", "pip", "install", "-r", str(ANALYZER_REQUIREMENTS)], cwd=ROOT
    )
    if result.returncode:
        # Not fatal: every other stage still runs, and the report says why
        # static_analysis failed.
        print("Could not install PE analyzer dependencies; PE static analysis will be unavailable.",
              file=sys.stderr, flush=True)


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


def find_osslsigncode(configured: str) -> str | None:
    """Resolve the configured verifier, falling back to the standard PATH name."""
    configured = configured.strip() or "osslsigncode"
    if Path(configured).is_file():
        return str(Path(configured).resolve())
    return shutil.which(configured) or shutil.which("osslsigncode")


def osslsigncode_install_command() -> list[str] | None:
    if os.name == "nt":
        winget = command_for("winget")
        return (winget + ["install", "--exact", "--id", "MichalTrojnara.osslsigncode",
                          "--source", "winget", "--accept-source-agreements",
                          "--accept-package-agreements"] if winget else None)
    if sys.platform == "darwin":
        brew = command_for("brew")
        return brew + ["install", "osslsigncode"] if brew else None
    if sys.platform.startswith("linux") and shutil.which("apt-get"):
        command = ["apt-get", "install", "-y", "osslsigncode"]
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            sudo = command_for("sudo")
            return sudo + command if sudo else None
        return command
    return None


def ensure_osslsigncode(configured: str) -> None:
    """Offer a package-manager install; signature evidence stays optional if declined."""
    executable = find_osslsigncode(configured)
    if executable:
        # Pass the resolved path to the backend and its static-ML child process.
        os.environ["OSSLSIGNCODE_PATH"] = executable
        return

    command = osslsigncode_install_command()
    print("osslsigncode is missing. PE static scoring will lack verified-publisher evidence.",
          file=sys.stderr, flush=True)
    if command is None:
        print("Install osslsigncode and set OSSLSIGNCODE_PATH in backend/.env.",
              file=sys.stderr, flush=True)
        return
    printable = " ".join(command)
    if not sys.stdin.isatty():
        print(f"Install it manually with: {printable}", file=sys.stderr, flush=True)
        return
    try:
        answer = input(f"Install osslsigncode now? This uses your system package manager: {printable} [y/N] ")
    except EOFError:
        return
    if answer.strip().casefold() not in {"y", "yes"}:
        print("Continuing without signature verification.", file=sys.stderr, flush=True)
        return

    result = subprocess.run(command, cwd=ROOT)
    if result.returncode:
        print("osslsigncode installation failed; continuing without signature verification.",
              file=sys.stderr, flush=True)
        return
    executable = find_osslsigncode("osslsigncode")
    if not executable:
        print("Installation completed. Restart the launcher so it can find osslsigncode on PATH.",
              file=sys.stderr, flush=True)
        return
    os.environ["OSSLSIGNCODE_PATH"] = executable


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
        # The backend's Python stages use this environment unless
        # backend/.env sets PYTHON_PATH (see backend/src/config.js).
        runtime_python = prepare_ml_python()
        ensure_analyzer_support(runtime_python)

        # Read the same dotenv and environment settings as the backend.
        settings = subprocess.check_output(node + ["-e", """
            const config = require('./src/config');
            console.log(JSON.stringify({
              port: config.port, python: config.pythonPath,
              behavioralUrl: config.sandboxUrl && config.behavioralMlUrl,
              osslsigncodePath: process.env.OSSLSIGNCODE_PATH || 'osslsigncode',
            }));
        """], cwd=BACKEND, text=True)
        config = json.loads(settings)
        ensure_office_analysis_support(config["python"])
        ensure_osslsigncode(config["osslsigncodePath"])
        site_url = f"http://localhost:{config['port']}/"
        backend_health = f"{site_url}api/health"
        behavioral_url = urllib.parse.urlsplit(config["behavioralUrl"])
        with ExitStack() as services:
            running = []
            if behavioral_url.scheme == "http" and behavioral_url.hostname in {"localhost", "127.0.0.1", "::1"}:
                health_url = behavioral_url._replace(path="/health", query="", fragment="").geturl()
                if not healthy(health_url, "models"):
                    python = runtime_python
                    print(f"Starting behavioral ML at {health_url}", flush=True)
                    running.append(start_service(services, [
                        str(python), str(ML_SERVER), "--serve", "--host",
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
