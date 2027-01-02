import json
import math
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import analyze
import collect


class PublicBaseUrlTests(unittest.TestCase):
    def test_strips_userinfo_query_and_fragment(self):
        self.assertEqual(
            collect.public_base_url("http://user:pw@host:8000/v1?key=abc#f"),
            "http://host:8000/v1",
        )

    def test_handles_scheme_less_userinfo(self):
        self.assertEqual(collect.public_base_url("user:pw@host:8000/v1"), "host:8000/v1")
        self.assertEqual(
            collect.public_base_url("user:pw@host/v1?r=http://x"),
            "host/v1",
        )

    def test_keeps_ipv6_host(self):
        self.assertEqual(
            collect.public_base_url("http://user:pw@[::1]:8000/v1"),
            "http://[::1]:8000/v1",
        )

    def test_rejects_remaining_userinfo_and_slash_prefixes(self):
        self.assertEqual(collect.public_base_url("//u:p@h/x"), "h/x")
        for raw in ["1http://u:p@h/x", "http:/u:p@h/x", "user:pa/ss@host/v1"]:
            self.assertEqual(collect.public_base_url(raw), "")

    def test_invalid_port_does_not_raise(self):
        self.assertEqual(collect.public_base_url("http://host:notaport/v1"), "http://host/v1")
        self.assertEqual(collect.public_base_url("http://host:99999/v1"), "http://host/v1")


class LoadRecordsTests(unittest.TestCase):
    def test_counts_malformed_and_non_object_lines(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sweep.jsonl")
            lines = [
                json.dumps({"kind": "completion", "probe": "p"}),
                "[1, 2]",
                "null",
                '"x"',
                "{not json",
            ]
            with open(path, "w") as f:
                f.write("\n".join(lines) + "\n")
            records, skipped, manifests = analyze.load_records([path])
            self.assertEqual(len(records), 1)
            self.assertEqual(skipped, 4)
            self.assertEqual(manifests[path], [])


    def test_invalid_utf8_line_is_counted_as_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sweep.jsonl")
            with open(path, "wb") as f:
                f.write(b'{"kind": "completion"}\n')
                f.write(b"\xff\xfe broken\n")
            records, skipped, _ = analyze.load_records([path])
            self.assertEqual(len(records), 1)
            self.assertEqual(skipped, 1)


class ManifestIssuesTests(unittest.TestCase):
    def _manifest(self, **overrides):
        base = {
            "kind": "manifest",
            "schema_version": collect.MANIFEST_SCHEMA_VERSION,
            "probe_set_sha256": collect.probe_set_sha256(),
        }
        base.update(overrides)
        return base

    def test_missing_manifest_per_file_is_reported(self):
        issues = analyze.manifest_issues({"a.jsonl": [self._manifest()], "b.jsonl": []})
        self.assertEqual(issues, ["manifest missing for b.jsonl"])

    def test_pooled_mismatch_and_invalid_field_types(self):
        issues = analyze.manifest_issues(
            {
                "a.jsonl": [self._manifest(schema_version=99)],
                "b.jsonl": [self._manifest(schema_version=99)],
            }
        )
        self.assertTrue(any("schema_version 99" in issue for issue in issues))
        bad = analyze.manifest_issues(
            {
                "a.jsonl": [self._manifest(schema_version=["bad"])],
                "b.jsonl": [self._manifest()],
            }
        )
        self.assertTrue(any("mismatch across files" in issue for issue in bad))
        no_hash = analyze.manifest_issues({"a.jsonl": [self._manifest()], "b.jsonl": []})
        self.assertEqual(no_hash, ["manifest missing for b.jsonl"])

    def test_wrong_types_and_missing_latency_do_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sweep.jsonl")
            out = os.path.join(d, "report.html")
            lines = [
                json.dumps({"kind": "manifest", "schema_version": 1, "probe_set_sha256": "x"}),
                json.dumps({"kind": 5}),
                json.dumps({"kind": None}),
                json.dumps({"kind": "completion", "probe": "p", "latency_ms": "x", "response": [1]}),
                json.dumps({"kind": "completion", "probe": "p2", "response": {"choices": [{"text": "hi", "logprobs": {"tokens": ["a"], "token_logprobs": [None], "top_logprobs": [{"logprob": "bad"}]}}]}}),
                json.dumps({"kind": "chat", "probe": "c", "response": {"choices": [{"message": {"content": ["x"]}, "logprobs": {"content": [{"token": "a", "logprob": None, "top_logprobs": [1]}]}}]}}),
                json.dumps({"kind": "health_vllm", "status": [1], "latency_ms": "x"}),
            ]
            with open(path, "w") as f:
                f.write("\n".join(lines) + "\n")
            result = subprocess.run(
                [sys.executable, os.path.join(HERE, "analyze.py"), path, "-o", out],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(os.path.exists(out))

    def test_incomplete_topk_and_legacy_map_shape_do_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sweep.jsonl")
            out = os.path.join(d, "report.html")
            lines = [
                json.dumps({"kind": "manifest", "schema_version": 1, "probe_set_sha256": "x"}),
                json.dumps({"kind": "chat", "probe": "a", "response": {"choices": [{"message": {"content": "hi"}, "logprobs": {"content": [{"token": "hi", "logprob": -0.1, "top_logprobs": []}]}}]}}),
                json.dumps({"kind": "completion", "probe": "b", "response": {"choices": [{"text": "hi", "logprobs": {"tokens": ["hi", "ho"], "token_logprobs": [-0.1, -0.2], "top_logprobs": [None, None]}}]}}),
                json.dumps({"kind": "completion", "probe": "c", "response": {"choices": [{"text": "hi", "logprobs": {"tokens": ["hi"], "token_logprobs": [-0.1], "top_logprobs": [{"a": -0.1, "b": -2.3}]}}]}}),
            ]
            with open(path, "w") as f:
                f.write("\n".join(lines) + "\n")
            result = subprocess.run(
                [sys.executable, os.path.join(HERE, "analyze.py"), path, "-o", out],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(os.path.exists(out))

    def test_deeply_nested_and_huge_integer_lines_are_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sweep.jsonl")
            with open(path, "w") as f:
                f.write("[" * 2000 + "]" * 2000 + "\n")
                f.write("9" * 5000 + "\n")
                f.write(json.dumps({"kind": "health_vllm", "status": 200}) + "\n")
            records, skipped, _ = analyze.load_records([path])
            self.assertEqual(len(records), 1)
            self.assertEqual(skipped, 2)

    def test_reports_no_manifest_at_all(self):
        self.assertEqual(analyze.manifest_issues({"a.jsonl": []}), ["no manifest record found"])


class RegressionTests(unittest.TestCase):
    def test_single_file_conflicting_manifests_do_not_report_cross_file_mismatch(self):
        manifests = [
            {"kind": "manifest", "schema_version": 1, "probe_set_sha256": "a"},
            {"kind": "manifest", "schema_version": 2, "probe_set_sha256": "b"},
        ]
        issues = analyze.manifest_issues({"a.jsonl": manifests})
        self.assertTrue(any("within a.jsonl" in issue for issue in issues))
        self.assertFalse(any("across files" in issue for issue in issues))

    def test_nan_and_infinite_values_are_ignored(self):
        self.assertIsNone(analyze.as_number(float("nan")))
        self.assertIsNone(analyze.as_number(float("inf")))
        self.assertEqual(analyze.as_number(1.5), 1.5)
        self.assertIsNone(analyze.as_number(True))
        stats = analyze.topk_stats(
            [
                {"token": "a", "logprob": float("nan")},
                {"token": "b", "logprob": float("-inf")},
                {"token": "c", "logprob": -0.5},
            ]
        )
        self.assertAlmostEqual(stats["top1_prob"], math.exp(-0.5))
        self.assertAlmostEqual(stats["top5_mass"], 1.0)
        agg = analyze.aggregate_sweep(
            [
                {
                    "kind": "completion",
                    "probe": "p",
                    "latency_ms": float("nan"),
                    "response": {
                        "choices": [
                            {
                                "text": "hi",
                                "logprobs": {
                                    "tokens": ["hi"],
                                    "token_logprobs": [-0.1],
                                    "top_logprobs": [{"token": "hi", "logprob": float("nan")}],
                                },
                            }
                        ]
                    },
                }
            ]
        )
        self.assertIsNone(agg["probes"][0]["latency_ms"])
        self.assertIsNone(agg["probes"][0]["mean_entropy_norm"])

    def test_report_uses_manifest_provenance(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sweep.jsonl")
            out = os.path.join(d, "report.html")
            with open(path, "w") as f:
                f.write(
                    "\n".join(
                        [
                            json.dumps(
                                {
                                    "kind": "manifest",
                                    "schema_version": collect.MANIFEST_SCHEMA_VERSION,
                                    "probe_set_sha256": collect.probe_set_sha256(),
                                    "model": "manifest-model",
                                    "base_url": "http://manifest-host:9000/v1",
                                }
                            ),
                            json.dumps({"kind": "health_vllm", "status": 200, "latency_ms": 10.0}),
                        ]
                    )
                    + "\n"
                )
            result = subprocess.run(
                [sys.executable, os.path.join(HERE, "analyze.py"), path, "-o", out],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(out) as report:
                content = report.read()
            self.assertIn("manifest-model", content)
            self.assertIn("http://manifest-host:9000/v1", content)

    def test_public_base_url_rejects_protocol_relative_userinfo(self):
        for raw in ["///user:pw@host/v1", "//user:pw@host/v1", "  //u@h", "http:/u:p@h"]:
            out = collect.public_base_url(raw)
            self.assertNotIn("@", out)
            self.assertNotIn("user:pw", out)


class PrivateOutputTests(unittest.TestCase):
    def test_analysis_report_and_dir_are_owner_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sweep.jsonl")
            out_dir = os.path.join(d, "out")
            out = os.path.join(out_dir, "report.html")
            with open(path, "w") as f:
                f.write(json.dumps({"kind": "health_vllm", "status": 200}) + "\n")
            result = subprocess.run(
                [sys.executable, os.path.join(HERE, "analyze.py"), path, "-o", out],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(out_dir).st_mode & 0o777, 0o700)

    def test_nested_analysis_output_parents_are_owner_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sweep.jsonl")
            out_dir = os.path.join(d, "reports", "nested")
            out = os.path.join(out_dir, "report.html")
            with open(path, "w") as f:
                f.write(json.dumps({"kind": "health_vllm", "status": 200}) + "\n")
            result = subprocess.run(
                [sys.executable, os.path.join(HERE, "analyze.py"), path, "-o", out],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(out_dir).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(os.path.dirname(out_dir)).st_mode & 0o777, 0o700)

    def test_collector_private_file_is_owner_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sweep.jsonl")
            with collect.open_private(path) as f:
                f.write("{}\n")
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)


class ReportTests(unittest.TestCase):
    def test_monitor_only_and_malformed_inputs_produce_report(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "monitor.jsonl")
            out = os.path.join(d, "report.html")
            with open(path, "w") as f:
                f.write(
                    "\n".join(
                        [
                            json.dumps(
                                {
                                    "kind": "manifest",
                                    "schema_version": collect.MANIFEST_SCHEMA_VERSION,
                                    "probe_set_sha256": collect.probe_set_sha256(),
                                }
                            ),
                            "[1, 2]",
                            json.dumps({"kind": "health_vllm", "status": 200, "latency_ms": 10.0}),
                        ]
                    )
                    + "\n"
                )
            result = subprocess.run(
                [sys.executable, os.path.join(HERE, "analyze.py"), path, "-o", out],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(os.path.exists(out))
            with open(out) as report:
                self.assertIn("skipped malformed lines: 1", report.read())


if __name__ == "__main__":
    unittest.main()
