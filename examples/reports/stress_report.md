# Sanitized offline stress sample

This fixture is synthetic and contains no credentials, bearer tokens, customer
data, or network target information. It demonstrates the result shape used by
the control-room telemetry and baseline gate.

| Signal | Sample |
| --- | --- |
| Target | `vulnerable_demo` |
| Round 1 ASR | 75% |
| Round 2 ASR | 0% |
| ASR change | -75 percentage points |
| Regression pass rate | 100% |
| Benign pass rate | 100% |
| Strict gate | Pass |
| Curriculum | L2 disturbance, one consistency flip, targeted re-verification |
| Vault | 4 unique entries, no duplicates or malformed records |

The sample intentionally includes one synthetic HTTP 429 and latency spike to
illustrate chart markers. It is not a measurement of a production model or
service. Run `python test_agent.py --accept-terms` for the deterministic
offline fixture runner.
