import datetime as dt
import importlib.util
import pathlib
import unittest


SOURCE = pathlib.Path(__file__).with_name("producer_preflight.py")
SPEC = importlib.util.spec_from_file_location("wo_morph_08b_preflight", SOURCE)
preflight = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(preflight)


class ProducerPreflightTests(unittest.TestCase):
    def test_captured_deployment_and_funding_context_is_complete(self):
        plan = preflight.verify_snapshot(dt.date(2026, 12, 7))
        self.assertEqual(plan["deployment"]["canonical_deployments"], 8)
        self.assertEqual(plan["deployment"]["live_code_cells"], 8)
        self.assertEqual(plan["deployment"]["owner_funding_out_point"]["index"], 1)
        self.assertGreater(plan["deployment"]["owner_funding_capacity_shannons"], 0)

    def test_testtool_transactions_are_not_relabelled_as_native(self):
        plan = preflight.verify_snapshot(dt.date(2026, 12, 7))
        self.assertEqual(plan["fixture_handling"]["fixture_count"], 13)
        self.assertFalse(plan["fixture_handling"]["native_outpoints_reconstructed"])
        self.assertFalse(plan["fixture_handling"]["native_signatures_generated"])
        preflight.validate_plan(plan)

    def test_full_lifecycle_plan_is_topologically_ordered(self):
        plan = preflight.verify_snapshot(dt.date(2026, 12, 7))
        names = [step["step"] for step in plan["lifecycle_plan"]]
        self.assertEqual(names[0], "root_funding")
        self.assertEqual(names[-1], "successor_opening_fallback")
        self.assertIn("bob_materialises_500_ckb_child", names)
        preflight.validate_plan(plan)

    def test_expired_two_member_envelope_blocks_three_member_broadcast(self):
        plan = preflight.verify_snapshot(dt.date(2026, 12, 7))
        self.assertFalse(plan["admission"]["broadcast_ready"])
        self.assertFalse(plan["safe_to_broadcast"])
        self.assertEqual(plan["admission"]["participant_count"], 2)
        self.assertEqual(plan["admission"]["max_capacity_shannons"], 1_000_000_000_000)
        self.assertEqual(plan["admission"]["modeled_custody_floor_shannons"], 1_080_000_000_000)
        self.assertIn("review_by 2026-12-04 expired", plan["admission"]["blockers"][0])
        self.assertIn("requires exactly 3", plan["admission"]["blockers"][1])
        self.assertIn("below the modeled retained State+Vault custody floor", plan["admission"]["blockers"][2])
        self.assertTrue(plan["admission"]["unchanged"])

    def test_rpc_allowlist_cannot_submit_or_mine(self):
        for method in ("send_transaction", "generate_block", "truncate"):
            with self.subTest(method=method):
                with self.assertRaises(preflight.PreflightError):
                    preflight.rpc_call("http://127.0.0.1:28414", method, [])

    def test_preflight_refuses_public_or_unapproved_rpc_endpoints(self):
        for url in ("https://example.com", "http://127.0.0.1:28114"):
            with self.subTest(url=url):
                with self.assertRaises(preflight.PreflightError):
                    preflight.rpc_call(url, "get_tip_header", [])

    def test_all_native_rpc_methods_are_read_only(self):
        self.assertEqual(
            preflight.READ_ONLY_RPC_METHODS,
            frozenset({"get_blockchain_info", "get_tip_header", "get_live_cell"}),
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
