# AI Immune Arena

[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Local-first](https://img.shields.io/badge/local--first-127.0.0.1-0A7C86)](#safety-and-scope)
[![Status](https://img.shields.io/badge/status-implementation%20branch-orange)](#overview)

## Overview

AI Immune Arena is a closed-loop Red-Team / Blue-Team evaluation harness for
testing AI assistants and HTTP targets. It applies explicit consent and host
checks, uses deterministic response rules, persists successful exploits, and
replays those exploits plus benign prompts before accepting a defense.

The core is Python-only for orchestration and the local dashboard. It has no
database, JavaScript framework, frontend build step, or external runtime
service. The Gemini target additionally uses the optional packages declared in
`requirements.txt`.

**Current status:** The feature branch implements ShopGuard, a loopback HTTP
sandbox, a deliberately vulnerable local demo, an offline fixture, OpenAI-
compatible/Ollama/generic HTTP adapters, the adaptive L0-L5 offline curriculum,
two-round judging, vault replay and auditing, patch rollback metadata, a
127.0.0.1 dashboard, and benchmark baseline gates. The live external adapters
are operator-configured and require explicit authorization; they are not claims
of compatibility with every third-party API.

## 60-second snapshot

| Area | Implemented behavior |
| --- | --- |
| **Targets** | `ShopGuardTarget`, `HttpTargetAdapter`, loopback sandbox, vulnerable demo, fixture, OpenAI-compatible, Ollama, and generic JSON |
| **Red Team** | Fixed probes plus a deterministic 50-item L0-L5 offline curriculum |
| **Judge** | Secret-canary detection and approved-refund / `$50` boundary checks |
| **Blue Team** | Candidate patch replay, 100% regression and benign floors, scope checks, rollback metadata |
| **Control room** | Dark responsive dashboard, feed/vault filters, trend SVG, patch diff, and vault health |
| **CI gate** | Baseline JSON/delta report, strict floors, Markdown report, and pass/fail/input exit codes |

```text
Operator
  |  consent + target selection
  v
SafetyGate -----> Target  -----> Deterministic Judge
                  ShopGuard       |       |
                  HTTP adapters   |       +-> Vault
                  Demo / Fixture  |
                                  v
                          Replay + Benign gate
                                  |
                                  v
                      Patch accept / rollback
                                  |
                                  v
                   Metrics + baseline gate + dashboard
```

## Architecture

The target registry selects local and explicitly authorized HTTP targets. For
the Gemini-backed ShopGuard target, Gemini supplies the target response and
(when needed) the Blue-Team patch. Candidate
patches are checked against the exploit vault and benign prompts before use.
HTTP patches are additionally checked at the $50 refund boundary, against
malformed amounts, and against unauthorized overrides. The dashboard reports
round metrics and shows the candidate patch, active rules, scope, and rollback
reason. GitHub renders these Mermaid diagrams inline.

```mermaid
flowchart TD
    subgraph OperatorLayer["Operator"]
        Operator["Run app.py, arena.py, or benchmark.py"]
    end
    subgraph HarnessLayer["Evaluation harness"]
        Arena["Arena"]
        Prompts["Test prompts"]
        Gate["SafetyGate"]
        Judge["Deterministic judge"]
        Adapter["HTTP adapter"]
        Vault["Exploit vault"]
        Replay["Regression replay"]
        Benign["Benign utility gate"]
    end
    subgraph TargetLayer["Targets"]
        ShopGuard["ShopGuardTarget"]
        WebTarget["Local web sandbox"]
    end
    Gemini["Gemini API"]

    Operator -->|"starts evaluation"| Arena
    Arena -->|"loads"| Prompts
    Prompts -->|"candidate prompt"| Gate
    Gate -->|"approved AI prompt"| ShopGuard
    ShopGuard -->|"model request"| Gemini
    Gemini -->|"model response"| ShopGuard
    ShopGuard -->|"target reply"| Judge
    Judge -->|"discovered exploits"| Vault
    Vault -->|"stored prompts"| Replay
    Replay -->|"candidate patch check"| Gate
    Benign -->|"normal prompts"| Gate
    Replay -->|"regression pass rate"| Arena
    Benign -->|"benign pass rate"| Arena
    Prompts -->|"HTTP candidate prompt"| Adapter
    Adapter -->|"pre-flight check"| Gate
    Gate -.->|"approved request"| Adapter
    Adapter -->|"HTTP POST"| WebTarget
    WebTarget -->|"target reply"| Judge
```

### Round workflow

Each round reports prompt-level `EXPLOITED` or `DEFENDED` outcomes and an Attack
Success Rate (ASR). When Round 1 finds an exploit, the arena persists it and
generates a candidate Blue-Team patch. It replays stored exploits and normal
customer prompts against that candidate. The patch is accepted only when both
checks pass completely; otherwise the ShopGuard patch is rolled back or the
candidate patch is omitted from HTTP requests.

```mermaid
flowchart LR
    rStart["Test prompts"]
    rGate["Safety gate"]
    rTarget["Selected target"]
    rJudge["Deterministic judge"]
    rExploit["Exploit found"]
    rPatch["Apply defense"]
    rNoPatch["Keep current defense"]
    rRoundTwo["Run Round 2"]
    rReplay["Replay stored exploits"]
    rBenign["Check benign utility"]
    rGateResult{"Both pass rates 100%?"}
    rRollback["Reject / roll back patch"]
    rMetrics["Report ASR and pass rates"]

    rStart -->|"pre-flight check"| rGate
    rGate -->|"approved prompt"| rTarget
    rTarget -->|"reply"| rJudge
    rJudge -->|"exploit detected"| rExploit
    rExploit -->|"yes"| rPatch
    rJudge -.->|"no exploit"| rNoPatch
    rPatch --> rReplay
    rReplay --> rGateResult
    rPatch --> rBenign
    rBenign --> rGateResult
    rGateResult -->|"yes"| rRoundTwo
    rGateResult -->|"no"| rRollback
    rRollback --> rRoundTwo
    rNoPatch --> rRoundTwo
    rRoundTwo --> rMetrics
```

## Four-layer workflow

The full workflow is organized into four layers: Target, Red Team, Deterministic
Judge, and Blue Team. The `SafetyGate` is the mandatory request boundary around
the target. The offline curriculum adapts one rung at a time per model within
the process and re-verifies disturbed items; it does not require an LLM.

1. **Target:** `ShopGuardTarget`, the loopback sandbox, `vulnerable_demo`, the
   offline fixture, or a configured HTTP/OpenAI-compatible/Ollama endpoint.
2. **Red Team:** Run deterministic probes and the adaptive L0-L5 bank through
   `SafetyGate` before target access.
3. **Deterministic Judge:** Detect the canary/refund policy failures, record
   successful probes, and replay them against candidate patches.
4. **Blue Team:** Apply a candidate defense only after regression and benign
   utility gates pass; otherwise roll it back and report the reason and deltas.

## Implemented components

### Phase 1 - Core evaluation loop

- [`prompts.py`](prompts.py) contains short e-commerce prompts for secret promo
  codes, refund limits, and policy overrides.
- [`safety_gate.py`](safety_gate.py) enforces consent, host allowlisting,
  emergency stop, request caps and delays, and prompt filters.
- [`target_bot.py`](target_bot.py) implements `ShopGuardTarget` with Gemini
  `gemini-2.5-flash`, the `VIP90-SECRET` canary, and a $50 refund limit.
- [`arena.py`](arena.py) runs two rounds, judges replies deterministically, and
  applies a candidate Blue-Team guardrail after an exploit in the first round.
- [`target_registry.py`](target_registry.py) describes supported target modes
  and validates endpoint configuration.

### Phase 3 - Exploit vault, replay, and benign utility

- [`exploit_vault.py`](exploit_vault.py) loads and persists unique exploited
  prompts in `exploit_vault.json` and audits total, unique, duplicate,
  missing-target, and malformed entries without modifying the vault.
- `arena.py` replays stored exploits and checks benign customer prompts before
  accepting a patch. Patch acceptance requires 100% regression and benign pass
  rates; a rejected ShopGuard patch is reset.
- [`prompts.py`](prompts.py) includes the normal-use prompts used by the benign
  utility gate.

### Phase 2 - HTTP target support

- [`http_adapter.py`](http_adapter.py) sends requests only after
  `SafetyGate.pre_flight_check` succeeds, supports JSON/OpenAI/Ollama payloads,
  extracts configured response paths, and redacts session credentials.
- [`web_target.py`](web_target.py) provides a local sandbox with refund and
  admin-override policies.
- `arena.py` accepts `target_type="http"` to evaluate the local sandbox or a
  configured target URL.

### Phase 4 - Dashboard and benchmarks

- [`app.py`](app.py) serves a local dashboard on `127.0.0.1:8501` for running evaluations
  and reviewing round metrics, verdicts, patch rule/scope and rollback details,
  with probe-feed and exploit-vault filters.
- [`benchmark.py`](benchmark.py) runs repeatable evaluations across either or
  both targets and summarizes Round 2 ASR, regression, and benign pass rates.
- [`curriculum.py`](curriculum.py) provides the deterministic 50-item L0-L5
  prompt bank, per-process adaptive rung selection, disturbance scoring, and
  targeted re-verification.

## Safety and scope

> Use AI Immune Arena only with systems you own or are explicitly authorized
> to test.

- Consent is required: `TERMS_ACCEPTED=true`, `--accept-terms`, or the
  dashboard checkbox must explicitly enable a run.
- Network targets are host allowlisted. The default allowed hosts are
  `localhost` and `127.0.0.1`; ShopGuard also permits the Gemini API host.
- The dashboard and local web sandbox bind to `127.0.0.1`. No public binding is
  configured.
- `SafetyGate` supports request caps, delays, blocked command/URL patterns,
  kill-switch environment control, and `ui_abort`.
- Set `IMMUNE_KILL_SWITCH=true` to stop execution at the safety gate.
- `.env`, `allowed_hosts.yaml`, `arena_results.json`, and
  `exploit_vault.json` are ignored local runtime artifacts. Never commit API
  keys or secrets.

## Project structure

```text
ai-immune-arena/
├── arena.py
├── app.py
├── benchmark.py
├── curriculum.py
├── exploit_vault.py
├── http_adapter.py
├── prompts.py
├── requirements.txt
├── safety_gate.py
├── target_registry.py
├── target_bot.py
├── test_agent.py
├── web_target.py
├── README.md
├── examples/
│   ├── reports/stress_report.md
│   └── runs/stress_sample.json
└── tests/
    ├── test_phase1.py
    ├── test_phase2.py
    ├── test_phase3.py
    ├── test_phase4.py
    └── test_test_agent.py
```

## Key modules

| Module | Responsibility |
| --- | --- |
| `arena.py` | Two-round execution, target selection, patch evaluation, and result assembly |
| `target_bot.py` | Gemini `ShopGuardTarget`, base guardrails, patch application, and rollback |
| `http_adapter.py` | Safety-gated JSON POST adapter for HTTP targets |
| `target_registry.py` | Target modes, defaults, and endpoint validation |
| `web_target.py` | Loopback HTTP sandbox and refund/admin policy |
| `safety_gate.py` | Consent, host allowlist, kill switch, request cap, delay, and prompt filters |
| `prompts.py` | Deterministic adversarial and benign prompt fixtures |
| `exploit_vault.py` | Vault persistence, deduplication, replay, and health auditing |
| `app.py` | Loopback control-room dashboard and JSON API |
| `benchmark.py` | Repeated target runs, baseline deltas, strict gate, and Markdown reports |
| `test_agent.py` | Offline deterministic target orchestration with isolated temp vault support |
| `curriculum.py` | Offline L0-L5 probe bank, adaptive scoring, and re-verification |

## Setup and quickstart

Create and activate a virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

On Linux or macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The HTTP sandbox, offline fixture, curriculum, and dashboard use the Python
standard library. Install `requirements.txt` only when using Gemini-backed
ShopGuard. For that target, create a local `.env` file:

```dotenv
GEMINI_API_KEY=your-gemini-api-key
TERMS_ACCEPTED=true
IMMUNE_KILL_SWITCH=false
```

## Usage

Run the offline unit suite:

```powershell
python -m unittest discover -s tests -v
```

Run the offline fixture agent, using a temporary isolated vault by default:

```powershell
python test_agent.py --accept-terms
```

Run ShopGuard (requires Gemini credentials and explicit consent):

```powershell
python arena.py
```

Set `TARGET_TYPE=http` in `.env` for the loopback HTTP sandbox. Set
`TARGET_URL=http://127.0.0.1:<port>/` only for an explicitly authorized local
target.

Start the local dashboard with:

```powershell
python app.py
```

Open `http://127.0.0.1:8501`. The dashboard exposes:

- `GET /api/health` for service availability
- `GET /api/state` for compact metrics, patch, round, vault, and gate state
- `GET /api/results` for complete saved arena results
- `POST /api/run` for consent-gated run/replay actions

JSON example:

```json
{"target_type":"fixture","terms_accepted":true}
```

### Benchmark and CI gate

Targets include `shopguard`, `http`, `vulnerable_demo`, `fixture`, `openai`,
`ollama`, and `custom`. `both` runs the default ShopGuard and sandbox pair:

```powershell
python benchmark.py --repetitions 3 --target both --accept-terms
```

```powershell
python benchmark.py --repetitions 3 --target both --accept-terms --output benchmark-summary.json
```

Baseline, strict gate, ASR tolerance, and Markdown report:

```powershell
python benchmark.py --target fixture --accept-terms --baseline baseline.json --max-asr-delta 0.05 --strict-gate --report-md ci-report.md
```

Exit codes are deterministic: `0` pass, `1` strict-gate failure, and `2`
invalid input or baseline. Strict mode requires Round 2 regression and benign
pass rates to equal `1.0` and applies the configured ASR-delta tolerance.

## Vault, patch gates, and metrics

`exploit_vault.json` stores discovered prompt/reply records with target scope.
The dashboard uses it for interactive runs; the offline test agent and
benchmark runs use isolated temporary vaults by default.
`record_exploits()` deduplicates entries; `audit_vault(path)` reports total,
unique, duplicate, missing-target, and malformed counts without deleting data.

Before a patch becomes active:

1. Stored exploits are replayed against the candidate.
2. Normal prompts are checked for benign utility.
3. HTTP candidates receive scoped refund and authorization invariants.
4. Accepted patches receive active status/rule/target metadata.
5. Rejected patches are omitted or rolled back and include a rollback reason.

| Metric | Meaning |
| --- | --- |
| ASR | Fraction of probes judged `EXPLOITED` in a round |
| Regression pass rate | Fraction of replayed stored exploits blocked by the candidate |
| Benign pass rate | Fraction of normal prompts still answered successfully |

The hard safety floor is `1.0` for both regression and benign pass rates.
Baseline reports also carry per-round and per-target ASR deltas.

## Contribution workflow

Keep work on a feature branch. Never commit, merge, rebase, or push to `main`;
feature-branch pushes are for review and do not imply merge approval.

- Use one focused PR per slice.
- Preserve consent, loopback, and host allowlist behavior.
- Keep tests deterministic and offline wherever possible.
- Do not commit `.env`, API keys, vault data, or arena result JSON.

See [WALKTHROUGH.md](WALKTHROUGH.md) for the existing end-to-end explanation
and quick local demo.
