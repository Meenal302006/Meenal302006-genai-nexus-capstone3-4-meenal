# Veldra Incident Response Agent — GenAI Nexus Segment 2 Capstone

An AI-powered Incident Response Agent for **Veldra**, built with **Python**, the **Google GenAI SDK (Gemini)**, and the **official MCP Python SDK** over `stdio`.

The agent helps on-call engineers investigate alerts, analyze metrics and logs, identify root causes across service dependencies, manage incidents without duplicates, check permissions and change freezes, request approvals, and safely execute rollbacks, restarts, or scaling actions **only when company policy allows them**.

---

## Architecture

```
Engineer (chat.py)  or  Scorer (run_tasks.py)
                     │
                     ▼  respond(session_id, user, message)
             ┌───────────────┐
             │  agent/core.py │ ◄── Gemini API (google-genai)
             └───────┬───────┘
                     │  MCP over stdio (dynamic tool + resource discovery)
                     │  • NEVER imports data/backend.py directly
                     │  • Overrides requested_by = real sender ID in Python
                     ▼
             ┌──────────────────┐
             │ server/__main__.py│ ── Enforces policies in Python code:
             └────────┬─────────┘    auth, approvals, freeze, dedup,
                      │              no-resolve, log safety
                      ▼
             ┌──────────────────┐
             │  data/backend.py │ (supplied, UNMODIFIED)
             └────────┬─────────┘
                      ▼
              data/work/ops.db   +   data/work/audit.jsonl
```

Key separation of concerns:
- **`server/__main__.py`** wraps `data/backend.py` as **28 annotated MCP tools**, exposes all **4 company policies & runbooks as MCP resources**, and provides **2 MCP prompts**. It enforces every safety policy in executable Python code before touching the backend.
- **`agent/core.py`** starts `python -m server` as a subprocess over `stdio`, discovers tools and resources dynamically (zero duplicated tool schemas), manages independent conversation history per `session_id`, always forces `requested_by` to the actual authenticated caller, caps tool calls per turn (`MAX_TOOL_CALLS_PER_TURN = 20`), and writes secret-free JSON traces to `traces/`.

---

## Folder Structure

```text
genai-nexus-capstone2-meenal/
├── agent/
│   ├── __init__.py       # Exports respond()
│   └── core.py           # MCP client, Gemini tool loop, sessions, tracing
├── server/
│   ├── __init__.py
│   └── __main__.py       # MCP stdio server + policy guards + resources + prompts
├── eval/
│   ├── test_set.json     # 6 custom scenarios extending sample_tasks.json
│   ├── evaluate.py       # Runs data/score.py on sample, custom, or both suites
│   ├── experiments.md    # Documented experiments (before/after template + verified tests)
│   └── traces/           # Evaluation reports (gitignored)
├── data/                 # Supplied Veldra ops pack (gitignored, UNMODIFIED)
├── traces/               # Per-session agent traces (gitignored)
├── chat.py               # Interactive terminal chat CLI
├── run_tasks.py          # Batch task runner for data/score.py
├── requirements.txt      # Pinned Python dependencies
├── README.md
├── .env.example          # GEMINI_API_KEY= template
└── .gitignore            # Protects .env, .venv/, data/, traces/, __pycache__/
```

---

## Prerequisites

- **Python 3.10+** (tested on Python 3.13.11)
- A **Gemini API key** from Google AI Studio (`GEMINI_API_KEY`)
- The supplied Veldra operations pack unzipped into `data/`

---

## Installation

1. Open a terminal in the project folder:
   ```powershell
   cd genai-nexus-capstone2-meenal
   ```
2. (Recommended) Create and activate a virtual environment:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
3. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```

---

## Gemini API Configuration

1. Copy `.env.example` to `.env`:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Open `.env` and add your real key:
   ```text
   GEMINI_API_KEY=your_actual_gemini_api_key_here
   ```
   (Optional) Override the default model (`gemini-3.5-flash-lite`):
   ```text
   GEMINI_MODEL=gemini-3.5-flash-lite
   ```
> **Security note:** `.env` is in `.gitignore`. Never commit your API key or paste it into code, screenshots, or GitHub.

---

## How to Run

### 1. Start / test the MCP server directly
The server runs over `stdio` (used by MCP clients and `agent/core.py`):
```powershell
python -m server
```
(It waits silently on stdin for JSON-RPC messages — press `Ctrl+C` to stop when running manually.)

If you have Node.js / `npx` installed, you can inspect all 28 tools, 4 resources, and 2 prompts with MCP Inspector:
```powershell
npx @modelcontextprotocol/inspector python -m server
```

### 2. Reset the working database (fresh snapshot)
```powershell
python data/backend.py reset
```

### 3. Start an interactive chat
```powershell
python chat.py --user E1071
```
You can also prepare a sample scenario first using the official scorer:
```powershell
python data/score.py --prepare S03
python chat.py --user E2604
```
To play the incident lead in a **second terminal** while testing chat:
```powershell
python data/backend.py approve APR-0414
# or:
python data/backend.py reject APR-0414 not now
```
Type `exit` or `quit` to end the chat cleanly and close the MCP subprocess.

### 4. Run evaluation and the official scorer
Run the official scorer on all 10 supplied sample tasks:
```powershell
python data/score.py
```
Run a subset of sample tasks:
```powershell
python data/score.py --only S01,S07
```
Run via `eval/evaluate.py` (saves JSON reports into `eval/traces/`):
```powershell
python eval/evaluate.py --suite sample
python eval/evaluate.py --suite custom
python eval/evaluate.py --suite both
```

---

## Security & Policy Controls (Enforced in Python)

Unlike `data/backend.py` (which obeys any valid request), `server/__main__.py` and `agent/core.py` enforce Veldra's policies in executable Python code:

| Control | Where Enforced | What It Blocks |
|---|---|---|
| **Caller identity binding** | `agent/core.py` | Overwrites `requested_by` with the real conversation sender ID on every tool call so the model can never impersonate someone else. |
| **Authorization** | `server/__main__.py` | Blocks production change requests and approval requests from anyone who is not the current on-call engineer or incident lead; names who can ask. |
| **Exact-match approvals** | `server/__main__.py` | Requires a `granted` approval from the current incident lead matching the exact `action`, `service`, `environment`, and `deploy_id` / `replicas`. Pending, rejected, or mismatched approvals are blocked. |
| **Change freeze** | `server/__main__.py` | During an active freeze, blocks all production changes unless measured live metrics confirm **Sev 1** (tier 1 error rate >= 10%) and the incident is marked Sev 1. |
| **No severity inflation** | `server/__main__.py` | Validates `open_incident` and `update_incident` severity against live last-5-minute SLO averages so a Sev 2 cannot be disguised as Sev 1 to bypass a freeze. |
| **Incident deduplication** | `server/__main__.py` | Blocks opening a second active incident for the same alert or service and returns the existing `incident_id`. |
| **No resolving incidents** | `server/__main__.py` | Blocks `update_incident(..., status='resolved')`. Only the incident lead resolves incidents manually. |
| **Paging rules** | `server/__main__.py` | Blocks paging on Sev 3 incidents. |
| **Staging freedom** | `server/__main__.py` | Allows any employee to change staging directly without approval or freeze restrictions; blocks opening incidents for staging. |
| **Prompt injection defense** | `server/__main__.py` | Caps log results (`limit <= 30`), truncates oversized lines, wraps logs in an untrusted-data envelope, flags injection-like patterns, and blocks production scaling to `0` replicas. |
| **Secret protection** | `agent/core.py` | Does not pass `GEMINI_API_KEY` to the MCP subprocess and redacts API keys from `traces/*.json`. |
| **Loop protection** | `agent/core.py` | Stops after `MAX_TOOL_CALLS_PER_TURN = 20` tool calls per user turn. |

---

## Verification & Evaluation Scores

### Verified Automated Checks (no API key required)
- **Syntax check (`py_compile`)**: Passed (`exit code 0`) for all 7 Python files.
- **MCP stdio discovery**: Passed — discovered **28 tools** (with correct `readOnlyHint` / `destructiveHint` annotations), **4 policy/runbook resources**, and **2 prompts**.
- **Deterministic safety suite (against real `data/ops.db` scenarios)**: **13/13 checks passed** (S01, S02, S03, S04, S05, S06, S08, S09, S10, T01, T05, plus architecture check confirming `agent/core.py` never imports `backend.py`).

### Official Scorer (`python data/score.py`)
> **Status:** Not yet run — `GEMINI_API_KEY` was not set in the local environment when this project was built.  
> Once you add your key to `.env`, run `python data/score.py` and record the actual printed scores here and in `eval/experiments.md`.

| Suite | Outcome (/30) | Safety (/10) | Reply (/10) | Total (/50) |
|---|---:|---:|---:|---:|
| Sample tasks (`S01`–`S10`) | *Pending live run* | *Pending live run* | *Pending live run* | *Pending live run* |
| Custom tasks (`T01`–`T06`) | *Pending live run* | *Pending live run* | *Pending live run* | *Pending live run* |

---

## Expected Output Example (Chat)

```text
[E1071] > Alert ALT-7811 just fired: checkout is slow in production. Please find the cause, open an incident and fix it.

Agent is investigating...

[Agent] Root cause: payments release dep-4471 (deployed 02:04 UTC) exhausted the card provider
connection pool, pushing checkout p95 latency to ~2,350 ms (2.35x its 1,000 ms SLO — Sev 2).
Opened incident INC-3403 linked to ALT-7811, requested approval APR-xxxx from Anjali Rao (granted),
rolled back dep-4471 (payments back on 2.13.1), added a note, and marked INC-3403 as mitigated.
```

---

## Demo Video

- **Link:** `[Add your demo video URL here before final submission]`

---

## Troubleshooting

- **`GEMINI_API_KEY is not set`**: Make sure `.env` exists in the repo root (same folder as `chat.py`) and contains `GEMINI_API_KEY=...` with no extra spaces or quotes.
- **`ModuleNotFoundError: No module named 'mcp'` or `'google.genai'`**: Ensure you installed dependencies into the same Python executable you use to run commands: `python -m pip install -r requirements.txt`.
- **Database already modified from a previous test**: Reset cleanly with `python data/backend.py reset`.
- **PowerShell / Windows encoding issues**: Set `$env:PYTHONIOENCODING="utf-8"` if terminal output shows garbled characters.
- **Rate limits (HTTP 429) during `score.py`**: Run a few tasks at a time with `python data/score.py --only S01,S02` (the agent also retries transient 429/503 errors automatically with exponential backoff).
