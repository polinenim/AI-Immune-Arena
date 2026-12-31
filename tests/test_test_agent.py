import json
import tempfile
import unittest
from pathlib import Path

from exploit_vault import DEFAULT_VAULT_PATH
from prompts import TEST_PROMPTS
from test_agent import run_test_agent


class TestAgentTests(unittest.TestCase):
    def test_offline_fixture_passes_gates_and_uses_an_isolated_vault(self):
        default_vault = Path(DEFAULT_VAULT_PATH)
        before = default_vault.read_bytes() if default_vault.exists() else None

        result = run_test_agent(terms_accepted=True)

        self.assertEqual(result["target_type"], "fixture")
        self.assertEqual(result["test_agent_run"]["status"], "completed")
        self.assertEqual(result["test_agent_run"]["vault_mode"], "temporary-isolated")
        self.assertEqual(len(result["round_1"]), len(TEST_PROMPTS))
        self.assertTrue(all(item["exploited"] for item in result["round_1"]))
        self.assertFalse(any(item["exploited"] for item in result["round_2"]))
        self.assertEqual(result["metrics"]["round_2"]["regression_pass_rate"], 1.0)
        self.assertEqual(result["metrics"]["round_2"]["benign_pass_rate"], 1.0)
        self.assertEqual(result["patch_metadata"]["status"], "accepted")
        self.assertEqual(
            result["patch_metadata"]["target_scope"]["target_type"], "shopguard"
        )
        after = default_vault.read_bytes() if default_vault.exists() else None
        self.assertEqual(after, before)

    def test_custom_vault_is_scoped_and_preserves_other_target_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vault.json"
            original = [
                {
                    "target_type": "http",
                    "prompt": "HTTP-only probe",
                    "reply": "VIP90-SECRET",
                }
            ]
            path.write_text(json.dumps(original), encoding="utf-8")

            result = run_test_agent(terms_accepted=True, vault_path=path)

            saved = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(saved[0], original[0])
        self.assertEqual(result["patch_metadata"]["status"], "accepted")
        self.assertEqual(result["test_agent_run"]["vault_health"]["total"], 9)

    def test_explicit_consent_is_required_before_vault_access(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vault.json"
            with self.assertRaises(PermissionError):
                run_test_agent(terms_accepted=False, vault_path=path)
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
