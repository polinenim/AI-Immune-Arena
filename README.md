# AI Agent Safety Harness

## Status
Prototype (paused for now).

## The Idea
A small local harness to test AI agents and APIs against explicit rules, then check that fixes do not break normal user requests.

## Current Version
A local Python prototype with built-in test cases that run offline (`python -m unittest discover -s tests -v`), plus optional Gemini Flash support for live target and patch testing.

## Possible Next Version
Someone interested in extending it could add dynamic, multi-turn tests; richer target assertions, such as state and tool checks; or live model benchmarks.
