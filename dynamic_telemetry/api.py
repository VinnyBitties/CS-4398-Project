#!/usr/bin/env python3
import os
import shutil
import uuid
import time
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import JSONResponse

# Import orchestration and telemetry parsing functions from detonate.py
from detonate import push_file, exec_guest, pull_file, revert_snapshot, parse_telemetry, qga

app = FastAPI(
    title="Malware Sandbox Detonation Engine",
    description="Automated headless Windows detonation and Sysmon telemetry extraction API",
    version="1.0.0"
)

UPLOAD_DIR = os.path.expanduser("~/sandbox_uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

@app.get("/health")
def health_check():
    """Verify that the VM agent is responsive and healthy."""
    try:
        qga("guest-ping")
        return {"status": "ready", "vm": "win10-sandbox", "agent": "connected"}
    except Exception as e:
        return {"status": "degraded", "vm": "win10-sandbox", "error": str(e)}

@app.post("/detonate")
async def detonate_sample(
    file: UploadFile = File(...),
    timeout: int = Form(default=15)
):
    """
    Accepts an uploaded file from the web UI, triggers VM detonation,
    and returns the structured telemetry JSON.
    """
    job_id = str(uuid.uuid4())[:8]
    clean_name = os.path.basename(file.filename).replace(" ", "_") 
    safe_filename = f"{job_id}_{clean_name}"
    "{job_id}_{os.path.basename(file.filename)}"
    local_path = os.path.join(UPLOAD_DIR, safe_filename)
    evtx_path = os.path.join(UPLOAD_DIR, f"{job_id}_telemetry.evtx")
    guest_sample_path = f"C:\\Tools\\{safe_filename}"
    guest_evtx_path = "C:\\Tools\\run.evtx"

    # 1. Save uploaded file to host disk
    with open(local_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    try:
        # 2. Check VM Agent
        qga("guest-ping")

        # 3. Stage file into Windows guest
        push_file(local_path, guest_sample_path)

        # 4. Detonate headlessly
        exec_guest("cmd.exe", ["/c", "start", "", guest_sample_path])

        # 5. Wait for sample to run while Sysmon logs
        time.sleep(timeout)

        # 6. Flush Sysmon logs to disk inside Windows
        exec_guest(
            "cmd.exe",
            ["/c", f"wevtutil.exe epl Microsoft-Windows-Sysmon/Operational {guest_evtx_path} /ow:true"],
            wait=True
        )

        # 7. Pull the raw EVTX back to host
        pull_file(guest_evtx_path, evtx_path)

        # 8. Parse binary logs into structured JSON
        report = parse_telemetry(evtx_path)

        # Attach execution metadata
        report["job_id"] = job_id
        report["original_filename"] = file.filename
        report["timeout_seconds"] = timeout

        return JSONResponse(content=report)

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Detonation failed: {str(e)}")

    finally:
        # 9. Always restore clean snapshot
        revert_snapshot()
        # Clean up host staging payload
        if os.path.exists(local_path):
            os.remove(local_path)
