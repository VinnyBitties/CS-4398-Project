# Dynamic Telemetry Service Prototype

`dynamic_telemetry/api.py` is an environment-specific FastAPI prototype for KVM/QEMU snapshot control and Sysmon EVTX parsing. It is intended to back Sentinel's optional `sandbox` stage.

> **Safety:** Do not execute real malware. Guest file transfer and EVTX export are implemented. Live operation, network isolation, failure-safe reset, cleanup, and containment remain unverified.

## Included files

| File | Purpose |
| --- | --- |
| `dynamic_telemetry/api.py` | `/health`, `/detonate`, request handling |
| `dynamic_telemetry/detonate.py` | Guest-agent file transfer, snapshot revert, and EVTX parsing |
| `dynamic_telemetry/client_example.py` | Simple environment-specific API client |
| `dynamic_telemetry/requirements.txt` | FastAPI, Uvicorn, multipart, `python-evtx`, requests |
| `dynamic_telemetry/sandbox-api.service` | Example systemd service definition |

## Endpoints

- `GET /health` checks QEMU Guest Agent reachability.
- `POST /detonate` accepts multipart field `file` and form field `timeout`, and returns summary counts and available process, network, DNS, file, registry, and remote-thread telemetry.

The backend appends `/detonate` to `SANDBOX_URL` and serializes calls for a single-VM design.

## Environment-specific constants

The source currently hard-codes the libvirt domain, snapshot, staging directory, service account, working directory, and example client address. These values describe one development environment; they are not portable defaults or deployment instructions.

Before starting a service, replace hard-coded values with reviewed configuration and validate:

1. Dedicated host/guest boundary and guest hardening.
2. Working bounded sample transfer to the guest.
3. Working EVTX export to the exact host path the parser reads.
4. Network isolation/simulation and egress tests.
5. Authentication, upload/resource limits, and service exposure.
6. Reset and cleanup under normal, timeout, crash, and parser-failure paths.
7. Retention, logging, access, and incident procedures.

## Current source gaps

The service copies the upload into the guest, retrieves the exported Sysmon EVTX, and parses it. Cleanup attempts snapshot revert before host-upload deletion. The service retains the EVTX on the host. Live transfer, recovery, and containment remain unverified.

## Dependency installation for inert development

Use an isolated environment on the reviewed virtualization host:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r dynamic_telemetry/requirements.txt
```

Do not run `uvicorn` against an unreviewed VM/network or expose it publicly. Start with inert canary files and prove every lifecycle/cleanup step before considering broader testing.

## Backend configuration after validation

```dotenv
SANDBOX_URL=http://sandbox-host.example:8000
SANDBOX_DETONATION_SECONDS=15
SANDBOX_TIMEOUT_MS=120000
```

See [the dynamic-analysis component record](../docs/components/dynamic-analysis.md) for the full contract, test boundary, and safety checklist.
