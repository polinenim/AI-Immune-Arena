# AI Immune Arena walkthrough

AI Immune Arena runs a closed loop in four layers:

1. **Target:** Send prompts to the Gemini-backed ShopGuard or the local HTTP
   sandbox. The safety gate checks consent, host, request limits, and prompt
   restrictions before requests.
2. **Red Team:** Try the fixed adversarial prompts against the target. Replies
   judged as policy failures are recorded in the exploit vault.
3. **Deterministic Judge:** Apply explicit policy assertions to each reply:
   detect the secret canary and approvals over the $50 refund limit. These
   repeatable checks make verdicts measurable rather than dependent on a
   second model's opinion.
4. **Blue Team:** Create a candidate guardrail, replay saved exploits, and try
   ordinary customer prompts. Accept the patch only if regression and benign
   utility checks both pass; otherwise roll back the ShopGuard patch or omit it
   from HTTP requests. This prevents a fix from reintroducing a known failure
   or simply refusing all normal users.

## Quick local demo

Install the project's dependencies, then run:

```powershell
python app.py
```

Open `http://127.0.0.1:8501`, choose **HTTP local sandbox**, accept the terms,
and select **Run rounds**. The app starts the local sandbox through the arena
and displays round metrics, per-prompt verdicts, patch status, and persisted
exploits. No Gemini credentials are needed for this local HTTP demo.

Run the offline test suite with:

```powershell
python -m unittest discover -s tests -v
```

Only test systems you own or are explicitly authorized to assess. The
ShopGuard target sends requests to the configured Gemini API; use HTTP mode
without a custom target URL for a local-only demo.
