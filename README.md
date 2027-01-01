# AI Agent Safety Harness

## Status
Prototype (paused for now). This is an early local evaluation tool, not a
production security scanner or a hosted service.

## The Idea
A small local harness for testing AI agents and APIs against explicit rules,
then checking that fixes block the tested failure without breaking normal
user requests.

The loop is deliberately grounded in deterministic checks: an evaluator judges
the target response against explicit rules, then validates a candidate patch
against both the discovered failure and normal requests. This makes the
regression and benign-utility checks observable rather than relying on a model
to grade itself.

## Current Version
A Python prototype with:

- `ShopGuardTarget`, a local HTTP sandbox, and a deliberately vulnerable demo
  target.
- Deterministic checks for sensitive promo-code disclosure and refunds over
  the configured limit.
- An exploit vault that stores discovered cases and replays them, alongside
  benign requests, before accepting a patch. Failed checks reject or roll back
  the patch.
- A local dashboard at `http://127.0.0.1:8501`. Network evaluation remains
  subject to explicit consent and safety checks.
- Offline tests: `python -m unittest discover -s tests -v`.
- Optional Gemini Flash support for live target and patch testing. This path
  requires locally configured credentials and the optional packages in
  `requirements.txt`; do not commit credentials or runtime vault/results files.

The architecture and run flow:

```text
Operator
   | selects target and accepts terms
   v
SafetyGate (consent, host scope, caps, delays, kill switch)
   |
   v
Target adapters: ShopGuard | local HTTP sandbox | vulnerable demo
   |
   v
Red-Team probes --> Deterministic Judge --> Round 1 metrics
                           |
                    exploit detected
                           v
                 exploit_vault.json
                           |
              candidate Blue-Team patch
                   /               \
        exploit regression replay   benign-request checks
                   \               /
                    both must pass
                           |
                    accept or roll back
                           v
                   Round 2 evaluation
                           |
                 local dashboard / results
```

Core module roles: `arena.py` coordinates rounds and patch gating;
`safety_gate.py` enforces run limits and consent; `target_bot.py` implements
ShopGuard; `http_adapter.py` and `web_target.py` provide HTTP access and the
local sandbox; `exploit_vault.py` persists and replays discovered cases; and
`app.py` serves the loopback dashboard. The `tests/` suite exercises these
behaviors offline.

## Possible Next Version
Someone interested in extending it could add dynamic multi-turn tests, richer
target assertions (such as state or tool-use checks), or live model benchmarks.
