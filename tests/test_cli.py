"""CLI tests: the exit-code contract, output files, refusal to
overwrite inputs, the codes command, and --version."""

import json
import os
import unittest

from util import DriftCase


class TestCli(DriftCase):

    def setUp(self):
        super().setUp()
        self.docs = self.base_docs(12)
        self.corpus = self.jsonl(self.docs, "base.jsonl")
        self.charter_path = os.path.join(self.tmp, "charter.json")
        code, out, err = self.cli("charter", self.corpus, "-o",
                                  self.charter_path, "--label", "base")
        self.assertEqual(code, 0, err)

    def test_audit_clean_exit_zero(self):
        code, out, err = self.cli("audit", "--charter",
                                  self.charter_path, self.corpus)
        self.assertEqual(code, 0, err)
        self.assertIn("verdict: CLEAN", out)

    def test_audit_drift_exit_one(self):
        drift_docs = [dict(d, status="escalated") for d in self.docs[:1]] \
            + self.docs[1:]
        drift_corpus = self.jsonl(drift_docs, "drift.jsonl")
        code, out, _err = self.cli("audit", "--charter",
                                   self.charter_path, drift_corpus)
        self.assertEqual(code, 1)
        self.assertIn("verdict: DRIFT", out)
        self.assertIn("DP-006", out)

    def test_audit_refuse_exit_two(self):
        garbage = self.jsonl_text("garbage\nmore garbage\n", "bad.jsonl")
        code, out, _err = self.cli("audit", "--charter",
                                   self.charter_path, garbage)
        self.assertEqual(code, 2)
        self.assertIn("verdict: REFUSE", out)

    def test_audit_bad_charter_exit_two(self):
        bad = os.path.join(self.tmp, "bad.json")
        with open(bad, "w") as fh:
            fh.write("{}")
        code, _out, err = self.cli("audit", "--charter", bad, self.corpus)
        self.assertEqual(code, 2)
        self.assertIn("DP-018", err)

    def test_missing_subcommand_is_usage_error(self):
        code, _out, err = self.cli()
        self.assertEqual(code, 3)
        self.assertIn("usage error", err)

    def test_unknown_flag_is_usage_error(self):
        code, _out, err = self.cli("audit", "--nope")
        self.assertEqual(code, 3)
        self.assertIn("usage error", err)

    def test_missing_input_is_not_a_usage_error(self):
        missing = os.path.join(self.tmp, "missing.jsonl")
        code, _out, err = self.cli("charter", missing)
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_charter_prints_json_without_dash_o(self):
        code, out, _err = self.cli("charter", self.corpus)
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["driftproof"], 1)

    def test_charter_writes_with_dash_o(self):
        out = os.path.join(self.tmp, "c2.json")
        code, _stdout, _err = self.cli("charter", self.corpus, "-o", out)
        self.assertEqual(code, 0)
        with open(out) as fh:
            self.assertEqual(json.load(fh)["driftproof"], 1)

    def test_charter_refuses_to_overwrite_corpus(self):
        code, _out, err = self.cli("charter", self.corpus, "-o",
                                    self.corpus)
        self.assertEqual(code, 3)
        self.assertIn("refusing", err)

    def test_audit_writes_md_and_json(self):
        md = os.path.join(self.tmp, "r.md")
        js = os.path.join(self.tmp, "r.json")
        code, _out, _err = self.cli("audit", "--charter",
                                    self.charter_path, self.corpus,
                                    "-o", md, "--report-json", js)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(md))
        self.assertTrue(os.path.exists(js))
        with open(js) as fh:
            self.assertEqual(json.load(fh)["verdict"], "CLEAN")

    def test_audit_refuses_report_over_input(self):
        code, _out, err = self.cli("audit", "--charter",
                                   self.charter_path, self.corpus,
                                   "-o", self.corpus)
        self.assertEqual(code, 3)
        self.assertIn("refusing", err)

    def test_codes_command(self):
        code, out, _err = self.cli("codes")
        self.assertEqual(code, 0)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 18)
        self.assertTrue(lines[0].startswith("DP-001"))
        self.assertTrue(lines[-1].startswith("DP-018"))

    def test_version_flag(self):
        code, out, _err = self.cli("--version")
        self.assertEqual(code, 0)
        self.assertIn("driftproof", out)

    def test_diff_exit_zero_identical(self):
        same = os.path.join(self.tmp, "same.json")
        with open(self.charter_path) as fh:
            payload = fh.read()
        with open(same, "w") as fh:
            fh.write(payload)
        code, out, _err = self.cli("diff", self.charter_path, same)
        self.assertEqual(code, 0)
        self.assertIn("verdict: CLEAN", out)

    def test_diff_exit_one_different(self):
        other_docs = [dict(d, status="escalated") for d in self.docs[:1]] \
            + self.docs[1:]
        other_corpus = self.jsonl(other_docs, "other.jsonl")
        other = os.path.join(self.tmp, "other.charter.json")
        self.cli("charter", other_corpus, "-o", other)
        code, out, _err = self.cli("diff", self.charter_path, other)
        self.assertEqual(code, 1)
        self.assertIn("DP-006", out)

    def test_diff_writes_with_dash_o(self):
        out = os.path.join(self.tmp, "d.md")
        code, _stdout, _err = self.cli("diff", self.charter_path,
                                       self.charter_path, "-o", out)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(out))

    def test_no_stray_temp_files_after_writes(self):
        md = os.path.join(self.tmp, "r.md")
        self.cli("audit", "--charter", self.charter_path, self.corpus,
                 "-o", md, "--report-json", md + ".json")
        stray = [f for f in os.listdir(self.tmp)
                 if f.startswith(".driftproof-")]
        self.assertEqual(stray, [])


if __name__ == "__main__":
    unittest.main()
