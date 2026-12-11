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


# scikit-learn 1.9.1 (pinned in requirements.txt to match the bundled models)
# needs Python 3.11 or newer. macOS's built-in python3 is 3.9.
MIN_PYTHON = (3, 11)
# Prefer versions with ready-made packages for every dependency: yara-python
# 4.5.4 has no Python 3.14 wheels, so on 3.14 it has to compile and usually
# fails. 3.14 is used only when nothing older is installed.
PREFERRED_PYTHON = ["3.13", "3.12", "3.11"]
PYTHON_CANDIDATES = PREFERRED_PYTHON + ["3.14"]


def python_version(command: list[str]) -> tuple[int, int] | None:
    try:
        out = subprocess.run(
            command + ["-c", "import sys; print(sys.version_info[0], sys.version_info[1])"],
            capture_output=True, text=True, timeout=20,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode:
        return None
    try:
        major, minor = out.stdout.split()
        return int(major), int(minor)
    except ValueError:
        return None


def find_recent_python() -> list[str] | None:
    """A Python >= MIN_PYTHON to build the runtime with, preferring PREFERRED_PYTHON."""
    running = f"{sys.version_info[0]}.{sys.version_info[1]}"
    if running in PREFERRED_PYTHON:
        return [sys.executable]
    candidates: list[list[str]] = []
    if os.name == "nt":
        candidates += [["py", f"-{version}"] for version in PYTHON_CANDIDATES]
    for version in PYTHON_CANDIDATES:
        found = shutil.which(f"python{version}")
        if found:
            candidates.append([found])
        # Homebrew (Apple silicon, Intel) and python.org installers on macOS.
        for folder in ("/opt/homebrew/bin", "/usr/local/bin",
                       f"/Library/Frameworks/Python.framework/Versions/{version}/bin"):
            path = Path(folder) / f"python{version}"
            if path.is_file():
                candidates.append([str(path)])
    for command in candidates:
        version = python_version(command)
        if version and version >= MIN_PYTHON:
            return command
    if sys.version_info[:2] >= MIN_PYTHON:
        return [sys.executable]
    return None


def prepare_ml_python() -> Path:
    """Create the isolated runtime used by the backend's Python stages and the behavioral ML service."""
    python = ml_python_path()
    if python.is_file():
        version = python_version([str(python)])
        if version and version < MIN_PYTHON:
            print(f"The ML Python environment uses Python {version[0]}.{version[1]}; "
                  f"rebuilding it with Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]} or newer...", flush=True)
            base = find_recent_python()
            if not base:
                raise RuntimeError(missing_python_message())
            shutil.rmtree(ML_VENV)
    if not python.is_file():
        base = find_recent_python()
        if not base:
            raise RuntimeError(missing_python_message())
        print("Creating the ML Python environment...", flush=True)
        result = subprocess.run(base + ["-m", "venv", str(ML_VENV)], cwd=ROOT)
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


def analyzer_requirement(name: str) -> str:
    """The pinned line for `name` in malware_detection/requirements.txt."""
    for line in ANALYZER_REQUIREMENTS.read_text().splitlines():
        if line.strip().lower().startswith(name):
            return line.strip()
    return name


def ensure_analyzer_support(python: str) -> None:
    """Install pefile (required) and yara-python (optional) for malware_detection/analyze.py.

    They are installed one at a time: yara-python can fail to build (e.g. on
    Python 3.14, which has no ready-made package), and that must not stop
    pefile from installing. Without yara, the analyzer reports YARA as
    unavailable and everything else still runs.
    """
    def importable(module: str) -> bool:
        return subprocess.run([python, "-c", f"import {module}"], cwd=BACKEND,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

    def install(requirement: str) -> bool:
        return subprocess.run([python, "-m", "pip", "install", requirement], cwd=BACKEND).returncode == 0

    if not importable("pefile"):
        print("Installing the PE analyzer (pefile)...", flush=True)
        if not install(analyzer_requirement("pefile")):
            print("Could not install pefile; PE static analysis will be unavailable.",
                  file=sys.stderr, flush=True)
    if not importable("yara"):
        print("Installing YARA rule scanning (yara-python)...", flush=True)
        if not install(analyzer_requirement("yara-python")):
            print("Could not install yara-python, so YARA rule matching is off; the rest of the "
                  "PE analysis still runs. It installs on Python 3.11-3.13: delete ML/.venv-runtime "
                  "and start again with one of those installed.", file=sys.stderr, flush=True)


def missing_python_message() -> str:
    needed = f"{MIN_PYTHON[0]}.{MIN_PYTHON[1]}"
    if sys.platform == "darwin":
        how = "Install it with `brew install python@3.12`, or from https://www.python.org/downloads/macos/"
    elif os.name == "nt":
        how = "Install Python 3.12 from https://www.python.org/downloads/windows/"
    else:
        how = "Install python3.12 (and python3.12-venv) with your package manager"
    return (f"Python {needed} or newer is required for the ML models (this is Python "
            f"{sys.version_info[0]}.{sys.version_info[1]}). {how}, then run this file again.")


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
    if os.name == "nt" and configured.strip() in {"", "osslsigncode"}:
        return  # Static inference uses Windows trust for the default verifier.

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
        ensure_analyzer_support(config["python"])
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
