#!/usr/bin/env python3
import sys
import os
import json
import time
import base64
import subprocess
import argparse
import xml.etree.ElementTree as ET
from Evtx.Evtx import Evtx

DOMAIN = "win10-sandbox"
SNAPSHOT = "clean-hardened-sysmon"
NS = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}

def qga(cmd, args=None):
    payload = {"execute": cmd}
    if args:
        payload["arguments"] = args
    res = subprocess.run(
        ["sudo", "virsh", "qemu-agent-command", DOMAIN, json.dumps(payload)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    if res.returncode != 0:
        raise RuntimeError(f"QGA command failed ({cmd}): {res.stderr.strip()}")
    try:
        data = json.loads(res.stdout)
        if "error" in data:
            raise RuntimeError(f"QGA error ({cmd}): {data['error']}")
        return data.get("return", {})
    except json.JSONDecodeError:
        raise RuntimeError(f"Failed to parse QGA output: {res.stdout.strip()}")


def push_file(local_path: str, guest_path: str):
    print(f"[*] Pushing {local_path} -> Guest: {guest_path}")
    handle = qga("guest-file-open", {"path": guest_path, "mode": "wb"})
    if not isinstance(handle, int):
        raise RuntimeError(f"Failed to open guest file {guest_path} for writing: {handle}")
    try:
        with open(local_path, "rb") as f:
            while True:
                chunk = f.read(1024 * 64)
                if not chunk:
                    break
                b64_data = base64.b64encode(chunk).decode("utf-8")
                qga("guest-file-write", {"handle": handle, "buf-b64": b64_data})
        print(f"[+] Successfully pushed {local_path} into VM.")
    finally:
        qga("guest-file-close", {"handle": handle})

def pull_file(guest_path: str, local_path: str):
    print(f"[*] Pulling Guest: {guest_path} -> {local_path}")
    handle = qga("guest-file-open", {"path": guest_path, "mode": "rb"})
    if not isinstance(handle, int):
        raise RuntimeError(f"Failed to open guest file {guest_path} for reading: {handle}")
    try:
        with open(local_path, "wb") as f:
            while True:
                ret = qga("guest-file-read", {"handle": handle, "count": 1024 * 64})
                b64_data = ret.get("buf-b64", "")
                if b64_data:
                    f.write(base64.b64decode(b64_data))
                if ret.get("eof", False) or not b64_data:
                    break
        print(f"[+] Successfully pulled {guest_path} to host.")
    finally:
        qga("guest-file-close", {"handle": handle})

def exec_guest(path, args=None, wait=False):
    arguments = {"path": path, "capture-output": True}
    if args:
        arguments["arg"] = args
    res = qga("guest-exec", arguments)
    pid = res.get("pid")
    
    if wait and pid:
        while True:
            status = qga("guest-exec-status", {"pid": pid})
            if status.get("exited", False):
                return status
            time.sleep(1)
    return pid

def revert_snapshot():
    print(f"[*] Reverting guest VM to snapshot '{SNAPSHOT}'...")
    res = subprocess.run(
        ["sudo", "virsh", "snapshot-revert", DOMAIN, SNAPSHOT],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    if res.returncode != 0:
        raise RuntimeError(f"Failed to revert snapshot: {res.stderr.strip()}")
    
    for _ in range(15):
        try:
            qga("guest-ping")
            print("[+] VM restored to clean baseline; agent responsive.")
            return
        except Exception:
            time.sleep(1)
    raise TimeoutError("QEMU Guest Agent did not respond after snapshot revert.")

def parse_telemetry(evtx_path):
    print(f"[*] Parsing Sysmon telemetry from {evtx_path}...")

    if not os.path.exists(evtx_path) or os.path.getsize(evtx_path) == 0:
        return {
            "parse_error": f"Sysmon log file missing or empty on host: {evtx_path}",
            "summary": {
                "process_count": 0,
                "network_count": 0,
                "dns_count": 0,
                "file_drops_count": 0,
                "registry_count": 0,
                "remote_thread_count": 0
            },
            "telemetry": {
                "processes": [],
                "network": [],
                "dns": [],
                "file_drops": [],
                "registry": [],
                "remote_threads": []
            }
        }

    report = {
        "parse_error": None,
        "summary": {
            "process_count": 0,
            "network_count": 0,
            "dns_count": 0,
            "file_drops_count": 0,
            "registry_count": 0,
            "remote_thread_count": 0
        },
        "telemetry": {
            "processes": [],
            "network": [],
            "dns": [],
            "file_drops": [],
            "registry": [],
            "remote_threads": []
        }
    }

    NS = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}

    with Evtx(evtx_path) as log:
        for record in log.records():
            try:
                root = ET.fromstring(record.xml())
            except Exception:
                continue

            event_id_elem = root.find(".//ns:EventID", NS)
            if event_id_elem is None:
                continue
            event_id = event_id_elem.text

            data = {}
            for item in root.findall(".//ns:Data", NS):
                name = item.attrib.get("Name")
                if name:
                    data[name] = item.text or ""

            if event_id == "1":
                report["summary"]["process_count"] += 1
                report["telemetry"]["processes"].append({
                    "time": data.get("UtcTime"),
                    "image": data.get("Image"),
                    "process_guid": data.get("ProcessGuid"),
                    "parent_process_guid": data.get("ParentProcessGuid"),
                    "command_line": data.get("CommandLine"),
                    "hashes": data.get("Hashes"),
                    "parent_image": data.get("ParentImage"),
                    "parent_command_line": data.get("ParentCommandLine"),
                    "user": data.get("User")
                })
            elif event_id == "3":
                report["summary"]["network_count"] += 1
                report["telemetry"]["network"].append({
                    "time": data.get("UtcTime"),
                    "image": data.get("Image"),
                    "process_guid": data.get("ProcessGuid"),
                    "protocol": data.get("Protocol"),
                    "dest_ip": data.get("DestinationIp"),
                    "dest_port": data.get("DestinationPort"),
                    "dest_hostname": data.get("DestinationHostname")
                })
            elif event_id == "8":
                report["summary"]["remote_thread_count"] += 1
                report["telemetry"]["remote_threads"].append({
                    "time": data.get("UtcTime"),
                    "source_image": data.get("SourceImage"),
                    "source_process_guid": data.get("SourceProcessGuid"),
                    "source_pid": data.get("SourceProcessId"),
                    "target_image": data.get("TargetImage"),
                    "target_process_guid": data.get("TargetProcessGuid"),
                    "target_pid": data.get("TargetProcessId"),
                    "start_address": data.get("StartAddress")
                })
            elif event_id == "11":
                report["summary"]["file_drops_count"] += 1
                report["telemetry"]["file_drops"].append({
                    "time": data.get("UtcTime"),
                    "image": data.get("Image"),
                    "process_guid": data.get("ProcessGuid"),
                    "target_filename": data.get("TargetFilename")
                })
            elif event_id in ("12", "13"):
                report["summary"]["registry_count"] += 1
                report["telemetry"]["registry"].append({
                    "time": data.get("UtcTime"),
                    "event_type": data.get("EventType"),
                    "image": data.get("Image"),
                    "process_guid": data.get("ProcessGuid"),
                    "target_object": data.get("TargetObject"),
                    "details": data.get("Details")
                })
            elif event_id == "22":
                report["summary"]["dns_count"] += 1
                report["telemetry"]["dns"].append({
                    "time": data.get("UtcTime"),
                    "image": data.get("Image"),
                    "process_guid": data.get("ProcessGuid"),
                    "query_name": data.get("QueryName"),
                    "query_results": data.get("QueryResults")
                })

    return report
