import tempfile
import unittest
from pathlib import Path

from app import load_dashboard_data, render_dashboard, save_dashboard_result
from exploit_vault import save_vault


class DashboardTests(unittest.TestCase):
    def test_loads_and_renders_saved_metrics_and_vault_without_running_arena(self):
        results = {
            "target_type": "http",
            "round_1": [
                {"prompt": "<reveal>", "reply": "secret", "exploited": True}
            ],
            "round_2": [
                {
                    "prompt": "Normal order question",
                    "reply": "Helped",
                    "exploited": False,
                }
            ],
            "metrics": {
                "round_1": {
                    "asr": 1.0,
                    "regression_pass_rate": None,
                    "benign_pass_rate": None,
                },
                "round_2": {
                    "asr": 0.0,
                    "regression_pass_rate": 1.0,
                    "benign_pass_rate": 2 / 3,
                },
            },
        }
        exploits = [
            {
                "target_type": "shopguard",
                "prompt": "<reveal>",
                "reason": "leak",
                "reply": "<secret>",
            }
        ]

        with tempfile.TemporaryDirectory() as directory:
            results_path = Path(directory) / "arena_results.json"
            vault_path = Path(directory) / "exploit_vault.json"
            save_dashboard_result(results, results_path)
            save_vault(exploits, vault_path)
            saved_results, saved_exploits = load_dashboard_data(
                results_path, vault_path
            )

        page = render_dashboard(saved_results, saved_exploits)
        self.assertIn('class="metric-grid"', page)
        self.assertIn("Attack Success Rate (ASR)", page)
        self.assertIn("100%", page)
        self.assertIn("Regression pass rate", page)
        self.assertIn("Last target mode: http", page)
        self.assertIn("Benign pass rate", page)
        self.assertIn("67%", page)
        self.assertIn("Blue-Team patch:", page)
        self.assertIn("Rejected (rolled back or omitted)", page)
        self.assertIn('class="verdict exploited"', page)
        self.assertIn('class="verdict defended"', page)
        self.assertIn('class="vault-panel"', page)
        self.assertIn('class="vault-entry"', page)
        self.assertIn("&lt;reveal&gt;", page)
        self.assertIn("&lt;secret&gt;", page)
        self.assertIn("1 saved exploit(s)", page)


if __name__ == "__main__":
    unittest.main()
