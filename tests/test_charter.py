"""Charter inference tests: presence, types, enums, formats, numerics,
array windows, censoring, pointer escaping, malformed handling."""

import json
import os
import unittest

from util import DriftCase
import driftproof as engine


class TestCharterBasics(DriftCase):

    def test_charter_metadata(self):
        _path, payload, code = self.charter(self.base_docs(),
                                             label="prod@v1")
        self.assertEqual(code, 0)
        self.assertEqual(payload["driftproof"], 1)
        self.assertEqual(payload["label"], "prod@v1")
        self.assertEqual(payload["corpus"]["docs"], 12)
        self.assertEqual(payload["corpus"]["malformed"], 0)
        self.assertEqual(payload["corpus"]["bytes"],
                         payload["corpus"]["bytes"])

    def test_charter_sha256_is_corpus_hash(self):
        import hashlib
        docs = self.base_docs(3)
        corpus = self.jsonl(docs)
        with open(corpus, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        payload, code = engine.charter_command(corpus, None, None)
        self.assertEqual(code, 0)
        self.assertEqual(payload["corpus"]["sha256"], digest)

    def test_types_census(self):
        payload = self.charter(self.base_docs(6))[1]
        clause = {c["path"]: c for c in payload["clauses"]}
        self.assertEqual(clause["/status"]["types"], {"string": 6})
        self.assertEqual(clause["/items"]["types"], {"array": 6})
        self.assertEqual(clause["/items/*/qty"]["types"], {"number": 6})
        self.assertEqual(clause["/customer"]["types"], {"object": 6})
        self.assertEqual(clause["(root)"]["types"], {"object": 6})

    def test_presence_counts_docs_not_occurrences(self):
        docs = [{"items": [{"sku": "A"}, {"sku": "B"}]},
                {"items": [{"sku": "C"}]}]
        payload = self.charter(docs)[1]
        clause = {c["path"]: c for c in payload["clauses"]}
        self.assertEqual(clause["/items/*/sku"]["present"], 2)  # 2 docs
        self.assertEqual(clause["/items/*/sku"]["occurrences"], 3)

    def test_nulls_counted_as_type_and_rate(self):
        docs = [{"x": None}, {"x": None}, {"x": "a"}, {"x": "b"},
                {"x": "c"}, {"x": "d"}]
        payload = self.charter(docs)[1]
        clause = {c["path"]: c for c in payload["clauses"]}["/x"]
        self.assertEqual(clause["types"]["null"], 2)
        self.assertEqual(clause["types"]["string"], 4)

    def test_enum_literals_tracked(self):
        payload = self.charter(self.base_docs(12))[1]
        clause = {c["path"]: c for c in payload["clauses"]}["/status"]
        values = [v for v, _n in clause["literals"]]
        self.assertEqual(sorted(values), ["open", "pending", "resolved"])

    def test_booleans_tracked_as_literals(self):
        docs = [{"flag": True}, {"flag": True}, {"flag": False},
                {"flag": True}]
        payload = self.charter(docs)[1]
        clause = {c["path"]: c for c in payload["clauses"]}["/flag"]
        self.assertEqual(clause["literals"], [["false", 1], ["true", 3]])

    def test_int_literals_tracked(self):
        docs = self.base_docs(6)
        payload = self.charter(docs)[1]
        clause = {c["path"]: c for c in payload["clauses"]}[
            "/resolution_code"]
        values = [v for v, _n in clause["literals"]]
        self.assertEqual(sorted(values), ["1", "2", "3"])

    def test_floats_not_tracked_as_literals(self):
        docs = [{"score": 1.5}, {"score": 2.5}]
        payload = self.charter(docs)[1]
        clause = {c["path"]: c for c in payload["clauses"]}["/score"]
        self.assertEqual(clause["literals"], [])

    def test_long_literals_not_tracked(self):
        docs = [{"note": "a" * 300}, {"note": "b" * 300}]
        payload = self.charter(docs)[1]
        clause = {c["path"]: c for c in payload["clauses"]}["/note"]
        self.assertEqual(clause["literals"], [])

    def test_literals_censored_over_budget(self):
        docs = [{"tag": "v%03d" % i} for i in range(
            engine.MAX_LITERALS + 2)]
        payload = self.charter(docs)[1]
        clause = {c["path"]: c for c in payload["clauses"]}["/tag"]
        self.assertTrue(clause["literals_censored"])
        self.assertIsNone(clause["literals"])

    def test_kind_object_array_scalar(self):
        docs = [{"a": {"b": 1}, "c": [1, 2]}]
        payload = self.charter(docs)[1]
        clause = {c["path"]: c for c in payload["clauses"]}
        self.assertEqual(clause["/a"]["kind"], "object")
        self.assertEqual(clause["/c"]["kind"], "array")
        self.assertEqual(clause["/a/b"]["kind"], "scalar")

    def test_root_scalar_corpus(self):
        path = self.jsonl_text('"hello"\n"world"\n')
        payload, code = engine.charter_command(path, None, None)
        self.assertEqual(code, 0)
        clause = {c["path"]: c for c in payload["clauses"]}["(root)"]
        self.assertEqual(clause["types"], {"string": 2})


class TestFormats(DriftCase):

    def clause_for(self, values):
        path = self.jsonl([{"v": v} for v in values])
        payload, _code = engine.charter_command(path, None, None)
        return {c["path"]: c for c in payload["clauses"]}["/v"]

    def test_format_uuid(self):
        self.assertEqual(
            self.clause_for(["6ba7b810-9dad-41d1-80b4-00c04fd430c8",
                             "6ba7b810-9dad-41d1-80b4-00c04fd430c9",
                             "6ba7b810-9dad-41d1-80b4-00c04fd430c0",
                             "6ba7b810-9dad-41d1-80b4-00c04fd430c1"])
            ["format"]["name"], "uuid")

    def test_format_date_time(self):
        self.assertEqual(self.clause_for(
            ["2026-11-02T09:14:00Z"] * 4)["format"]["name"], "date-time")

    def test_format_date(self):
        self.assertEqual(self.clause_for(
            ["2026-11-02"] * 4)["format"]["name"], "date")

    def test_format_uri(self):
        self.assertEqual(self.clause_for(
            ["https://example.com/a"] * 4)["format"]["name"], "uri")

    def test_format_email(self):
        self.assertEqual(self.clause_for(
            ["a@example.com"] * 4)["format"]["name"], "email")

    def test_format_number_string(self):
        self.assertEqual(self.clause_for(
            ["42", "43", "44", "45"])["format"]["name"], "number-string")

    def test_format_boolean_string(self):
        self.assertEqual(self.clause_for(
            ["true", "false", "true", "false"])["format"]["name"],
            "boolean-string")

    def test_format_plain_is_none(self):
        self.assertIsNone(self.clause_for(["hello", "there", "hi",
                                           "hey"])["format"]["name"])

    def test_format_fraction(self):
        clause = self.clause_for(["2026-11-02", "not a date",
                                  "2026-11-03", "2026-11-04"])
        self.assertEqual(clause["format"]["name"], "date")
        self.assertEqual(clause["format"]["fraction"], 0.75)


class TestNumericsAndArrays(DriftCase):

    def test_numeric_window(self):
        docs = [{"n": v} for v in (3, 7, 7, 9, 2)]
        payload = self.charter(docs)[1]
        numeric = {c["path"]: c for c in payload["clauses"]}["/n"][
            "numeric"]
        self.assertEqual(numeric["min"], 2)
        self.assertEqual(numeric["max"], 9)
        self.assertEqual(numeric["ints"], 5)
        self.assertEqual(numeric["floats"], 0)

    def test_numeric_decimals(self):
        docs = [{"n": 1.25}, {"n": 2.5}, {"n": 3}]
        payload = self.charter(docs)[1]
        numeric = {c["path"]: c for c in payload["clauses"]}["/n"][
            "numeric"]
        self.assertEqual(numeric["max_decimals"], 2)
        self.assertEqual(numeric["floats"], 2)
        self.assertEqual(numeric["ints"], 1)

    def test_array_len_window(self):
        docs = [{"a": [1]}, {"a": [1, 2]}, {"a": [1, 2, 3]}]
        payload = self.charter(docs)[1]
        arr = {c["path"]: c for c in payload["clauses"]}["/a"]["array_len"]
        self.assertEqual(arr["min"], 1)
        self.assertEqual(arr["max"], 3)
        self.assertEqual(arr["count"], 3)

    def test_empty_array_records_no_children(self):
        docs = [{"a": []}, {"a": []}]
        payload = self.charter(docs)[1]
        paths = {c["path"] for c in payload["clauses"]}
        self.assertNotIn("/a/*", paths)


class TestPointerEscaping(DriftCase):

    def test_keys_with_slashes_and_tildes(self):
        docs = [{"a/b": 1, "c~d": 2, "e": 3}] * 2
        payload = self.charter(docs)[1]
        paths = {c["path"] for c in payload["clauses"]}
        self.assertIn("/a~1b", paths)
        self.assertIn("/c~0d", paths)
        self.assertIn("/e", paths)


class TestMalformed(DriftCase):

    def test_malformed_lines_counted(self):
        path = self.jsonl_text('{"a": 1}\nnot json\n{"a": 2}\n')
        payload, code = engine.charter_command(path, None, None)
        self.assertEqual(code, 1)
        self.assertEqual(payload["corpus"]["docs"], 2)
        self.assertEqual(payload["corpus"]["malformed"], 1)
        self.assertEqual(payload["corpus"]["malformed_lines"][0]["line"], 2)

    def test_malformed_majority_refuses(self):
        path = self.jsonl_text('broken\nalso broken\n')
        _payload, code = engine.charter_command(path, None, None)
        self.assertEqual(code, 2)

    def test_empty_corpus_refuses(self):
        path = self.jsonl_text("")
        payload, code = engine.charter_command(path, None, None)
        self.assertEqual(code, 2)

    def test_duplicate_keys_are_malformed(self):
        path = self.jsonl_text('{"a": 1, "a": 2}\n{"a": 3}\n')
        payload, code = engine.charter_command(path, None, None)
        self.assertEqual(code, 1)
        self.assertEqual(payload["corpus"]["malformed"], 1)

    def test_blank_lines_skipped(self):
        path = self.jsonl_text('{"a": 1}\n\n   \n{"a": 2}\n')
        payload, code = engine.charter_command(path, None, None)
        self.assertEqual(code, 0)
        self.assertEqual(payload["corpus"]["docs"], 2)

    def test_json_array_corpus(self):
        path = self.json_file([{"a": 1}, {"a": 2}, {"a": 3}])
        payload, code = engine.charter_command(path, None, None)
        self.assertEqual(code, 0)
        self.assertEqual(payload["corpus"]["docs"], 3)

    def test_json_single_object_corpus(self):
        path = self.json_file({"a": 1})
        payload, code = engine.charter_command(path, None, None)
        self.assertEqual(code, 0)
        self.assertEqual(payload["corpus"]["docs"], 1)

    def test_json_broken_file_is_malformed(self):
        path = self.json_file('{"a": 1')
        payload, code = engine.charter_command(path, None, None)
        self.assertEqual(code, 2)
        self.assertEqual(payload["corpus"]["docs"], 0)

    def test_ndjson_extension(self):
        path = self.jsonl_text('{"a": 1}\n{"a": 2}\n', "case.ndjson")
        payload, code = engine.charter_command(path, None, None)
        self.assertEqual(code, 0)
        self.assertEqual(payload["corpus"]["docs"], 2)


class TestCharterDeterminism(DriftCase):

    def test_charter_bytes_deterministic(self):
        docs = self.base_docs(8)
        path = self.jsonl(docs)
        out_a = os.path.join(self.tmp, "a.json")
        out_b = os.path.join(self.tmp, "b.json")
        engine.charter_command(path, out_a, "same")
        engine.charter_command(path, out_b, "same")
        with open(out_a, "rb") as fa, open(out_b, "rb") as fb:
            self.assertEqual(fa.read(), fb.read())

    def test_charter_sorts_paths(self):
        payload = self.charter(self.base_docs(4))[1]
        paths = [c["path"] for c in payload["clauses"]]
        self.assertEqual(paths, sorted(paths))


if __name__ == "__main__":
    unittest.main()
