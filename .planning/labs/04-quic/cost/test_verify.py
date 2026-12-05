import copy
import unittest

from verify import COUNTS, SEEDS, budget_comparison, check_gate, check_processes, check_schedule


def delivery():
    def counts(v1, v2):
        return {name: {"registered": 10, "delivered": delivered, "invalid": 0}
                for name, delivered in (("v1", v1), ("v2", v2))}
    return {"pilot": {"verified": True}, "main": {
        "status": "observed_pass", "cost": "pending", "reasons": [], "blocks": {
            f"block-{index}": {"verified": True, "reasons": [], "modes": {
                "on": {"counts": counts(0, 10)}, "off": {"counts": counts(10, 10)},
            }} for index in (1, 2)
        },
    }}


def schedule(series):
    counts = COUNTS[series]
    slots = []
    for workload, count in {"preflight": 1, **counts}.items():
        for trial in range(1, count + 1):
            order = ("v1", "v2") if trial % 2 else ("v2", "v1")
            for build in order:
                slots.append({"build": build, "transport": "quic", "workload": workload, "trial": trial})
    return {"seed": SEEDS[series], "counts": counts, "slots": slots}


class BudgetEvidenceTests(unittest.TestCase):
    def test_refuses_an_unverified_delivery_gate(self):
        complete = delivery()
        check_gate(complete)
        incomplete = copy.deepcopy(complete)
        del incomplete["main"]["blocks"]["block-2"]
        with self.assertRaises(ValueError):
            check_gate(incomplete)
        partial = copy.deepcopy(complete)
        partial_counts = partial["main"]["blocks"]["block-1"]["modes"]["on"]["counts"]
        partial_counts["v1"]["delivered"], partial_counts["v2"]["delivered"] = 1, 3
        check_gate(partial)
        complete["main"]["blocks"]["block-1"]["modes"]["on"]["counts"]["v2"]["delivered"] = 1
        with self.assertRaises(ValueError):
            check_gate(complete)

    def test_refuses_missing_and_duplicate_cost_slots(self):
        complete = schedule("main")
        check_schedule(complete, "main")
        incomplete = copy.deepcopy(complete)
        incomplete["slots"].pop()
        with self.assertRaises(ValueError):
            check_schedule(incomplete, "main")
        complete["slots"][3] = complete["slots"][2]
        with self.assertRaises(ValueError):
            check_schedule(complete, "main")

    def test_refuses_unbalanced_trial_order(self):
        complete = schedule("replay")
        complete["slots"][4], complete["slots"][5] = complete["slots"][5], complete["slots"][4]
        with self.assertRaises(ValueError):
            check_schedule(complete, "replay")

    def test_cost_thresholds_and_missing_pairs(self):
        limits = {"first_useful_ms_p95": 1.25, "goodput_mbit_s_p50": 0.85, "wire_tx_bytes_p50": 1.20}
        base = {"delivered": 2, **{key: 100 for key in limits}}
        candidate = {"delivered": 2, **{key: 100 * value for key, value in limits.items()}}
        matrix = {"v1": {"bulk": base}, "v2": {"bulk": candidate}}
        result = budget_comparison(matrix, {"bulk": 2}, limits)["bulk"]
        self.assertTrue(all(result["passes"].values()))
        candidate["first_useful_ms_p95"] = 126
        self.assertFalse(budget_comparison(matrix, {"bulk": 2}, limits)["bulk"]["passes"]["first_useful_ms_p95"])
        candidate["delivered"] = 1
        self.assertFalse(budget_comparison(matrix, {"bulk": 2}, limits)["bulk"]["available"])

    def test_refuses_changed_binary_and_mismatched_secret(self):
        builds = {"v1": {"executables": {"easytier-core": "a" * 64}}}
        def process(pid, ns, side):
            return {"sha256": "a" * 64, "pid": pid, "netns_inode": ns, "assigned_namespace": ns,
                    "secret_sha256": "b" * 64, "secure": False, "peer_pin_sha256": None,
                    "flags": {"enable_encryption": True},
                    "peers": ["quic://192.0.2.2:443"] if side == "client" else [],
                    "listeners": [] if side == "client" else ["quic://192.0.2.2:443"]}
        row = {"build": "v1", "attestation": {"client": process(10, 100, "client"),
                                               "server": process(11, 101, "server")}}
        self.assertEqual(check_processes(row, builds), "b" * 64)
        altered = copy.deepcopy(row)
        altered["attestation"]["client"]["sha256"] = "c" * 64
        with self.assertRaises(ValueError):
            check_processes(altered, builds)
        row["attestation"]["server"]["secret_sha256"] = "d" * 64
        with self.assertRaises(ValueError):
            check_processes(row, builds)


def self_test():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(BudgetEvidenceTests)
    result = unittest.TextTestRunner().run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    return {"self_test": "passed", "cost_cases": result.testsRun}
