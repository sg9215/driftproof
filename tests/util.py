"""Shared helpers for the driftproof test suite. Builds throwaway
corpora and charters; nothing here touches the network or anything
outside self.tmp."""

import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(
    _os.path.abspath(__file__))))

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import driftproof as engine

ENGINE = _os.path.join(_os.path.dirname(_os.path.dirname(
    _os.path.abspath(__file__))), "driftproof.py")


class DriftCase(unittest.TestCase):
    """Test case with a temp directory and corpus builders."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="dp-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    # -- builders ---------------------------------------------------------
    def jsonl(self, docs, name="case.jsonl"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            for doc in docs:
                fh.write(json.dumps(doc) + "\n")
        return path

    def jsonl_text(self, text, name="case.jsonl"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        return path

    def json_file(self, doc, name="case.json"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            if isinstance(doc, str):
                fh.write(doc)
            else:
                fh.write(json.dumps(doc))
        return path

    # -- engine shorthands ------------------------------------------------
    def charter(self, docs, label=None, name="base.jsonl",
                charter_name="charter.json"):
        corpus = self.jsonl(docs, name)
        out = os.path.join(self.tmp, charter_name)
        payload, code = engine.charter_command(corpus, out, label)
        return out, payload, code

    def audit(self, charter_path, docs_or_path, label=None,
              name="new.jsonl"):
        if isinstance(docs_or_path, (list, tuple)):
            corpus = self.jsonl(docs_or_path, name)
        else:
            corpus = docs_or_path
        return engine.audit_paths(charter_path, corpus, label)

    def diff(self, charter_a, charter_b):
        return engine.diff_paths(charter_a, charter_b)

    def codes(self, result):
        return [f["code"] for f in result["json"]["findings"]]

    def assert_code(self, result, code, present=True):
        found = [f for f in result["json"]["findings"]
                 if f["code"] == code]
        if present:
            self.assertTrue(
                found,
                "%s expected; got %s" %
                (code, [f["code"] for f in result["json"]["findings"]]))
        else:
            self.assertFalse(
                found,
                "%s must NOT fire; got %s" %
                (code, [f["code"] for f in result["json"]["findings"]]))

    def clean_audit(self, docs):
        """Charter from docs, audit the same docs: must be CLEAN."""
        charter_path, _payload, _code = self.charter(docs)
        return self.audit(charter_path, docs)

    # -- CLI shorthands ---------------------------------------------------
    def cli(self, *argv):
        proc = subprocess.run(
            [sys.executable, ENGINE] + [str(a) for a in argv],
            capture_output=True, text=True, timeout=120, cwd=self.tmp)
        return proc.returncode, proc.stdout, proc.stderr

    # -- fixtures ---------------------------------------------------------
    def base_docs(self, n=12):
        """A stable corpus: repeated enums, uuid/date-time/number shapes."""
        docs = []
        for i in range(n):
            docs.append({
                "ticket_id": "6ba7b810-9dad-41d1-80b4-00c04fd430%02d"
                              % (i + 1),
                "status": ["open", "pending", "resolved"][i % 3],
                "priority": ["low", "medium", "high"][i % 3],
                "created_at": "2026-11-%02dT10:00:00Z" % (i + 1),
                "customer": {"name": "customer%d" % (i + 1),
                             "email": "user%d@example.com" % (i + 1)},
                "items": [{"sku": "SKU-%d" % (i % 4),
                           "qty": (i % 3) + 1,
                           "unit_price": 9.99}],
                "total": 19.99 + i,
                "agent_notes": "note %d" % (i + 1),
                "resolution_code": (i % 3) + 1,
            })
        return docs
