"""Small Authenticode verification adapter used by static PE inference."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Any


def publisher_key(subject: str) -> str | None:
    """Extract a normalized organization from osslsigncode's certificate subject."""
    if not isinstance(subject, str):
        return None
    match = re.search(r"(?:^|/)O=([^/]+)", subject, flags=re.IGNORECASE)
    value = match.group(1) if match else None
    if value is None:
        match = re.search(r"(?:^|,)\s*O\s*=\s*([^,]+)", subject, flags=re.IGNORECASE)
        value = match.group(1) if match else None
    if value is None:
        # Owner-provided records may contain a publisher name after a manual
        # identity check instead of the certificate's full subject string.
        value = subject
    normalized = " ".join(value.casefold().split())
    return normalized or None


def verify_authenticode(path: str | None) -> dict[str, Any]:
    """Verify the file signature using Windows trust or an explicitly selected verifier."""
    if not path:
        return {"status": "unavailable", "reason": "sample_path_missing"}
    command = os.environ.get("OSSLSIGNCODE_PATH", "osslsigncode")
    if os.name == "nt" and command == "osslsigncode":
        from windows_authenticode import verify_windows_signature

        try:
            return verify_windows_signature(os.path.abspath(path))
        except (OSError, AttributeError):
            return {"status": "unavailable", "reason": "verification_failed_to_run"}
    executable = shutil.which(command) if not os.path.isabs(command) else command
    if not executable or not os.path.isfile(executable):
        return {"status": "unavailable", "reason": "verifier_not_found"}
    try:
        result = subprocess.run(
            [executable, "verify", "-in", path], capture_output=True,
            text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {"status": "unavailable", "reason": "verification_failed_to_run"}
    output = result.stdout + "\n" + result.stderr
    if "No signature found" in output or "No signature" in output:
        return {"status": "unsigned"}
    verified = result.returncode == 0 and "Signature verification: ok" in output
    subjects = [line.strip().removeprefix("Subject:").strip()
                for line in output.splitlines() if line.strip().startswith("Subject:")]
    # osslsigncode versions differ: some print Subject: /C=.../O=..., others
    # print the signer on its own as /C=.../O=.../CN=...
    signer = next((line.strip().removeprefix("Subject:").strip() for line in output.splitlines()
                   if "/O=" in line or ", O=" in line), "")
    if not signer and subjects:
        signer = subjects[0]
    key = publisher_key(signer)
    if verified and key:
        return {"status": "verified", "signer_subject": signer, "publisher_key": key}
    return {"status": "invalid", "signer_subject": signer or None}
