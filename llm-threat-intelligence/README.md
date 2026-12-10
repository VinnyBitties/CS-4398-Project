# LLM and Threat-Intelligence Prototype

This directory provides two prototype functions for Sentinel:

- Validate hash/IP/domain/URL indicators and check a small in-code demo intelligence map.
- Build an evidence prompt and optionally ask an OpenAI or Groq model for a plain-language explanation.

MITRE ATT&CK mapping, evidence citations, a production intelligence feed, and a versioned output schema are not implemented.

## Files

| File | Purpose |
| --- | --- |
| `threat_intel.py` | Indicator validation and demonstration-only lookup |
| `llm_analyzer.py` | JSON report loading, evidence prompt, and optional provider explanation |
| `sample_report.json` | Inert sample input for local prompt/demo lookup |
| `STATUS.md` | Current capability and gaps |

The production integration entry point is `backend/scripts/llm_bridge.py`, not the module's `__main__` demo.

## Install and configure

Use an isolated environment:

```bash
python3 -m venv .venv-llm
source .venv-llm/bin/activate
python -m pip install -r requirements.txt
```

Backend configuration:

```dotenv
PYTHON_PATH=../.venv-llm/bin/python
LLM_DIR=../llm-threat-intelligence
LLM_BRIDGE_PATH=./scripts/llm_bridge.py
LLM_TIMEOUT_MS=30000
# OPENAI_API_KEY=...
# OPENAI_API_KEY_FILE=...  # Path to a file containing just the key; takes priority over OPENAI_API_KEY
# GROQ_API_KEY=...
```

The bridge uses OpenAI `gpt-6-luna` when an OpenAI key is configured and Groq `openai/gpt-oss-20b` when only `GROQ_API_KEY` is configured. The OpenAI request sets `store=false`. Provider requests include the backend verdict and recorded observations from completed checks, such as signature results, YARA findings, publisher verification, model scores, and sandbox counts. Original files, filenames, feed identifiers such as hashes and URLs, raw strings, and command lines stay local. The report uses a local summary for missing keys, provider failures, or explanations that discuss incomplete checks. `explanation_status` reports `generated`, `skipped`, `error`, or `not_generated`.

## Demo lookup behavior

`threat_intel.py` validates indicator syntax. The built-in map contains reserved demonstration indicators only. `not_found` means only that the indicator is absent from that map; it is not a safety result.

## Security and privacy

- Keep provider keys in the backend's local `.env` or environment.
- Reports can contain sensitive URLs, telemetry, paths, commands, hashes, and indicators.
- Approve provider retention/training terms before external transmission.
- Treat extracted strings and model output as untrusted text; prompt injection remains a risk.
- Generated prose is not a verdict and has no sentence-level evidence citations.

See [the full component record](../docs/components/llm-threat-intelligence.md) for the bridge contract, fallback states, privacy gaps, and next work.
