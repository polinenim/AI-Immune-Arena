# AI Agent Safety Harness

## Status
Prototype (paused for now). This is an early local evaluation tool, not a
production security scanner or a hosted service.

## The Idea
A small local harness for testing AI agents and APIs against explicit rules,
then checking that fixes block the tested failure without breaking normal
user requests.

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

## Possible Next Version
Someone interested in extending it could add dynamic multi-turn tests, richer
target assertions (such as state or tool-use checks), or live model benchmarks.
