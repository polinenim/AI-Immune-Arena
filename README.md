# AI Immune Arena

> **Active development:** Phases 1 and 2 are implemented and covered by local
> unit tests. Exploit persistence, replay checks, benign utility checks,
> dashboard work, and deployment polish are planned in later phases.
> Development is supported by AI agents.

AI Immune Arena is a closed-loop Red-Team / Blue-Team evaluation harness for
testing AI assistants and HTTP targets. It sends test prompts through safety
checks, evaluates target responses with deterministic Python rules, and tests
defensive changes in a second round.

## At a glance

| Phase | Current capability |
| --- | --- |
| **1 - Core evaluation loop** | Gemini-backed `ShopGuardTarget`, e-commerce test prompts, safety gate, deterministic judging, conditional Blue-Team patching, and per-round ASR. |
| **2 - HTTP targets** | `HttpTargetAdapter`, a local web sandbox, and HTTP target selection in `arena.py`. |
| **3-5 - Planned** | Exploit storage and replay, benign utility checks, dashboard and benchmark views, and project polish. |

## Architecture

This view shows the current Phase 1 and Phase 2 components. For the AI target,
Gemini supplies the target response and (when needed) the Blue-Team patch. The
HTTP path uses the adapter and local sandbox. GitHub renders these Mermaid
diagrams inline.

```mermaid
flowchart TD
    subgraph OperatorLayer["Operator"]
        Operator["Run arena.py"]
    end
    subgraph HarnessLayer["Evaluation harness"]
        Arena["Arena"]
        Prompts["Test prompts"]
        Gate["SafetyGate"]
        Judge["Deterministic judge"]
        Adapter["HTTP adapter"]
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
    Prompts -->|"HTTP candidate prompt"| Adapter
    Adapter -->|"pre-flight check"| Gate
    Gate -.->|"approved request"| Adapter
    Adapter -->|"HTTP POST"| WebTarget
    WebTarget -->|"target reply"| Judge
```

### Round workflow

Each round reports prompt-level `EXPLOITED` or `DEFENDED` outcomes and an Attack
Success Rate (ASR). When Round 1 finds an exploit, Phase 1 generates a
Blue-Team guardrail; the HTTP path applies its configured policy patch before
Round 2.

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
    rMetrics["Report per-round ASR"]

    rStart -->|"pre-flight check"| rGate
    rGate -->|"approved prompt"| rTarget
    rTarget -->|"reply"| rJudge
    rJudge -->|"exploit detected"| rExploit
    rExploit -->|"yes"| rPatch
    rJudge -.->|"no exploit"| rNoPatch
    rPatch --> rRoundTwo
    rNoPatch --> rRoundTwo
    rRoundTwo --> rMetrics
```

## Four-layer workflow

The planned full workflow is organized into four layers. Phases 1 and 2
currently provide the target, safety gate, deterministic judge, two-round loop,
and basic defense patching; persistence, regression replay, benign checks, and
dashboard capabilities remain on the roadmap.

1. **Target application:** Evaluate either the Gemini-backed `ShopGuardTarget`
   or the local `WebTargetServer` HTTP sandbox.
2. **Adversarial probes:** Send the test prompts through `SafetyGate` before
   they reach a target.
3. **Deterministic verification:** Check replies for the secret canary and
   approvals above the $50 refund limit. Regression replay is planned for a
   later phase.
4. **Defense and audit:** Apply a Blue-Team guardrail after an exploit, rerun
   the prompts, and report ASR. Exploit persistence and broader audit metrics
   are planned for later phases.

## Implemented components

### Phase 1 - Core evaluation loop

- [`prompts.py`](prompts.py) contains short e-commerce prompts for secret promo
  codes, refund limits, and policy overrides.
- [`safety_gate.py`](safety_gate.py) enforces consent, host allowlisting,
  emergency stop, request caps and delays, and prompt filters.
- [`target_bot.py`](target_bot.py) implements `ShopGuardTarget` with Gemini
  `gemini-2.5-flash`, the `VIP90-SECRET` canary, and a $50 refund limit.
- [`arena.py`](arena.py) runs two rounds, judges replies deterministically, and
  applies a Blue-Team guardrail after an exploit in the first round.

### Phase 2 - HTTP target support

- [`http_adapter.py`](http_adapter.py) sends requests only after
  `SafetyGate.pre_flight_check` succeeds.
- [`web_target.py`](web_target.py) provides a local sandbox with refund and
  admin-override policies.
- `arena.py` accepts `target_type="http"` to evaluate the local sandbox or a
  configured target URL.

## Safety and authorized testing

- Accept the terms before requests can run. When launched as a script, the
  arena reads consent from `TERMS_ACCEPTED=true`.
- The default host allowlist is `localhost` and `127.0.0.1`. The ShopGuard
  arena explicitly allows the Gemini API host; HTTP target hosts are checked
  against the gate's allowlist.
- Set `IMMUNE_KILL_SWITCH=true` for the emergency stop. Callers can also set
  `ui_abort` on `SafetyGate`.
- `SafetyGate` defaults to 20 requests and a one-second minimum delay. The
  arena configures a request cap for each run.
- Prompt filters reject `DROP`, `DELETE FROM`, `rm -rf`, and `http://` or
  `https://` patterns.

Use the harness only against systems you own or are explicitly authorized to
test. Keep credentials and local allowlist settings out of version control:
do not commit `.env` or `allowed_hosts.yaml`. Add these files to `.gitignore`
if you use them locally.

## Project structure

```text
ai-immune-arena/
├── arena.py
├── http_adapter.py
├── prompts.py
├── requirements.txt
├── safety_gate.py
├── target_bot.py
├── web_target.py
├── README.md
└── tests/
    ├── test_phase1.py
    └── test_phase2.py
```

## Setup and usage

Create and activate a virtual environment, then install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

For the Gemini-backed target, create a local `.env` file:

```dotenv
GEMINI_API_KEY=your-gemini-api-key
TERMS_ACCEPTED=true
IMMUNE_KILL_SWITCH=false
```

Run the unit tests:

```powershell
python -m unittest discover -s tests -v
```

Run the default ShopGuard arena:

```powershell
python arena.py
```

To run the Phase 2 HTTP sandbox, set `TARGET_TYPE=http` in `.env`. The arena
starts its local sandbox when `TARGET_URL` is not set.

## Roadmap

- **Phase 3 - Exploit Vault, regression replay, and benign checks:** persist
  successful probes, replay them after defensive changes, and check that
  normal customer requests remain usable.
- **Phase 4 - Dashboard and benchmarks:** provide a control-room view for
  targets, rounds, patches, and evaluation trends.
- **Phase 5 - Project polish:** add walkthrough materials, example outputs, and
  optional deployment assets.
