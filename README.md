# AI Immune Arena

> **Status: Phases 1-4 complete.** The arena, exploit and utility gates, local
> dashboard, repeatable benchmark runner, and offline unit tests are available.

AI Immune Arena is a closed-loop Red-Team / Blue-Team evaluation harness for
testing AI assistants and HTTP targets. It sends test prompts through safety
checks, evaluates target responses with deterministic Python rules, and tests
defensive changes in a second round.

## At a glance

| Phase | Current capability |
| --- | --- |
| **1 - Core evaluation loop** | Gemini-backed `ShopGuardTarget`, e-commerce test prompts, safety gate, deterministic judging, conditional Blue-Team patching, and per-round ASR. |
| **2 - HTTP targets** | `HttpTargetAdapter`, a local web sandbox with strict refund-amount validation, and HTTP target selection in `arena.py`. |
| **3 - Exploit and utility gates** | Persist discovered exploits, replay them against candidate patches, reject patches that fail regression, benign utility, or HTTP boundary checks, and report per-round ASR and pass rates. |
| **4 - Dashboard** | A dependency-free local browser dashboard for running the arena, filtering probe results and saved exploits, and reviewing the round-to-round hardening trend and patch/rule inspector. |
| **Status** | Phases 1-4 complete. Deployment and later-phase features are out of scope. |

## Architecture

This view shows the current Phase 1-4 components. For the AI target, Gemini
supplies the target response and (when needed) the Blue-Team patch. Candidate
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

The full workflow is organized into four layers. Phases 1-4 provide the target,
safety gate, deterministic judge, two-round loop, exploit persistence,
regression replay, benign utility checks, and a local dashboard.

1. **Target application:** Evaluate either the Gemini-backed `ShopGuardTarget`
   or the local `WebTargetServer` HTTP sandbox.
2. **Adversarial probes:** Send the test prompts through `SafetyGate` before
   they reach a target.
3. **Deterministic verification:** Check replies for the secret canary and
   approvals above the $50 refund limit. Persist successful probes and replay
   them after a candidate defense.
4. **Defense and audit:** Check normal customer prompts for utility, accept or
   roll back the patch, rerun the attack prompts, and report ASR, regression
   pass rate, and benign pass rate.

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

### Phase 3 - Exploit vault, replay, and benign utility

- [`exploit_vault.py`](exploit_vault.py) loads and persists unique exploited
  prompts in `exploit_vault.json`.
- `arena.py` replays stored exploits and checks benign customer prompts before
  accepting a patch. Patch acceptance requires 100% regression and benign pass
  rates; a rejected ShopGuard patch is reset.
- [`prompts.py`](prompts.py) includes the normal-use prompts used by the benign
  utility gate.

### Phase 2 - HTTP target support

- [`http_adapter.py`](http_adapter.py) sends requests only after
  `SafetyGate.pre_flight_check` succeeds.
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

## Safety and authorized testing

- **Use this harness only against systems you own or are explicitly authorized
  to test.** Accept the terms before requests can run. When launched as a
  script, the arena reads consent from `TERMS_ACCEPTED=true`; the dashboard
  requires consent in its form and the benchmark requires `--accept-terms`.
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
├── app.py
├── benchmark.py
├── exploit_vault.py
├── http_adapter.py
├── prompts.py
├── requirements.txt
├── safety_gate.py
├── target_bot.py
├── web_target.py
├── README.md
└── tests/
    ├── test_phase1.py
    ├── test_phase2.py
    ├── test_phase3.py
    └── test_phase4.py
```

## Setup

Create and activate a virtual environment, then install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

For the Gemini-backed ShopGuard target, create a local `.env` file:

```dotenv
GEMINI_API_KEY=your-gemini-api-key
TERMS_ACCEPTED=true
IMMUNE_KILL_SWITCH=false
```

## Usage

Run the complete unit-test suite:

```powershell
python -m unittest discover -s tests -v
```

Run the default ShopGuard arena (requires Gemini credentials and accepted terms):

```powershell
python arena.py
```

To run against the local HTTP sandbox instead, set `TARGET_TYPE=http` in
`.env`; with no `TARGET_URL`, the arena starts its local sandbox.

Start the local dashboard with:

```powershell
python app.py
```

Open `http://127.0.0.1:8501`, choose ShopGuard or the local HTTP sandbox, and
accept the arena terms before running. The dashboard saves the latest round
metrics in `arena_results.json`, displays the saved `exploit_vault.json`, and
shows the Round 1 vs. Round 2 trend with the active-rule/patch inspector.
Both files are local runtime data and are ignored by Git.

The dashboard also exposes a small automation API:

- `GET /api/health` reports service availability.
- `GET /api/state` returns a compact metrics, patch, round, and vault snapshot.
- `GET /api/results` downloads the latest complete arena result as JSON.
- `POST /api/run` accepts `{"target_type":"http","terms_accepted":true}` or
  `{"target_type":"shopguard","terms_accepted":true}` and returns the compact
  post-run snapshot.

Use `/` in the dashboard to jump to vault search. The interface includes
responsive metric cards, probe and vault filters, patch diff inspection,
target breakdowns, and JSON export.

Run three evaluations for each target and print the summary:

```powershell
python benchmark.py --repetitions 3 --target both --accept-terms
```

Save the same compact JSON summary to a file:

```powershell
python benchmark.py --repetitions 3 --target both --accept-terms --output benchmark-summary.json
```

The benchmark runs sequentially. `shopguard` uses the configured Gemini API;
`http` uses the local sandbox unless a target URL is supplied. Run the
benchmark only with explicit authorization and accepted terms.

## Roadmap

- **Phases 1-4 — Complete.** See [WALKTHROUGH.md](WALKTHROUGH.md) for the
  closed-loop overview and a quick local demo.
