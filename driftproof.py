#!/usr/bin/env python3
"""driftproof - the output-contract drift auditor for AI agents.

Freeze a CHARTER of what a model actually emitted (fields, types,
enums, formats, null rates, numeric bounds, array lengths), then
cross-examine every future corpus against it - and prove, with cited
evidence, what changed after a model, prompt, provider, or schema
switch. `diff` compares two charters directly.

Commands: charter | audit | diff | codes. Zero dependencies, stdlib
only, offline, deterministic. The engine never calls a model, never
touches the network, and never writes an input file.

Untrusted-data policy: corpus values are DATA. Instruction-shaped
text is flagged (DP-016), never followed; credential-shaped values
are masked in every surface and never stored in a charter (DP-017).
Budgets are fail-closed (DP-015). Exit codes are a contract:
0 CLEAN, 1 DRIFT (findings), 2 REFUSE (fail-closed), 3 usage error.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from collections import Counter

try:
    from decimal import Decimal
except ImportError:  # pragma: no cover - decimal is stdlib
    Decimal = None

VERSION = "1.0.0"
ENGINE = "driftproof"
CHARTER_FORMAT = 1

# ---------------------------------------------------------------------------
# budgets (fail-closed, fixed and documented)
# ---------------------------------------------------------------------------
MAX_CORPUS_BYTES = 64 * 1024 * 1024
MAX_DOCS = 100_000
MAX_DOC_NODES = 100_000
MAX_TOTAL_NODES = 2_000_000
MAX_DEPTH = 64
MAX_PATHS = 20_000
MAX_LITERALS = 256          # distinct literals tracked per path
MAX_LITERAL_LEN = 256        # longer literals are not tracked (counted)
MAX_MALFORMED_LISTED = 32
MAX_FLAG_PATHS = 8           # injection/credential paths listed in reports
MAX_FLAG_SNIPPETS = 16

# ---------------------------------------------------------------------------
# comparison thresholds (documented, deterministic)
# ---------------------------------------------------------------------------
PRESENT_HIGH = 0.95         # charter presence >= this => required-ish
ABSENT_LOW = 0.05           # new presence <= this => effectively absent
PRESENCE_DROP = 0.25        # material presence drop
NEW_FIELD_MIN = 0.05        # new-only path presence >= this => field-added
NULL_CLEAN = 0.02           # charter null rate <= this
NULL_SPIKE = 0.25           # new null rate >= this (from clean) => spike
NULL_GROWTH = 0.30          # or null growth by this much
ENUM_DISTINCT_MAX = 24      # enum-ness: distinct literals <= this
ENUM_VALUE_MAX_LEN = 64     # ...and every literal this short
ENUM_DROPPED_MIN_FRAC = 0.05  # literal must be this common to be "dropped"
COLLAPSE_MIN_DISTINCT = 3   # cardinality collapse: charter had >= this

SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1}
SEVERITY_WEIGHT = {"high": 25, "medium": 10, "low": 3}

TAXONOMY = {
    "DP-001": ("field-dropped",
               "high",
               "charter presence >= 0.95, new presence <= 0.05: the field "
               "effectively vanished from the output"),
    "DP-002": ("presence-drop",
               "medium",
               "field presence dropped by >= 0.25 (documents containing "
               "the path became materially rarer)"),
    "DP-003": ("field-added",
               "medium",
               "path never seen in the charter appears in >= 0.05 of new "
               "documents (high when it appears in nearly every doc)"),
    "DP-004": ("type-changed",
               "high",
               "the dominant scalar type at a path changed (e.g. string "
               "timestamps became epoch numbers)"),
    "DP-005": ("null-rate-spike",
               "high",
               "nulls appeared or grew materially where the charter was "
               "clean (>= 0.25 from <= 0.02, or growth by >= 0.30)"),
    "DP-006": ("enum-value-added",
               "high",
               "a literal never seen in the charter appears in the new "
               "corpus at an enum-like path"),
    "DP-007": ("enum-value-dropped",
               "medium",
               "a charter literal that was >= 0.05 of occurrences is "
               "absent from the new corpus"),
    "DP-008": ("format-changed",
               "high",
               "the dominant string format changed (e.g. date-time -> "
               "date, uuid -> free text)"),
    "DP-009": ("precision-changed",
               "medium",
               "numeric precision changed (e.g. integer cents became "
               "floats, or decimals appeared/dropped)"),
    "DP-010": ("value-range-shift",
               "low",
               "new numeric values fall outside the charter's observed "
               "min/max window"),
    "DP-011": ("array-length-shift",
               "medium",
               "new array lengths fall outside the charter's observed "
               "min/max window"),
    "DP-012": ("shape-changed",
               "high",
               "the structural kind at a path changed (scalar <-> object "
               "<-> array)"),
    "DP-013": ("cardinality-collapse",
               "medium",
               "an enum-like path with >= 3 charter values emits a single "
               "repeated value (degenerate output)"),
    "DP-014": ("malformed-doc",
               "medium",
               "a corpus document failed to parse; it is skipped and "
               "counted, never guessed"),
    "DP-015": ("budget-exceeded",
               "high",
               "a fail-closed input budget was exceeded (bytes, docs, "
               "nodes, depth, paths); the audit REFUSEs rather than "
               "silently truncating"),
    "DP-016": ("injection-content",
               "medium",
               "instruction-shaped text found in a corpus value; flagged "
               "as untrusted data, never followed"),
    "DP-017": ("credential-content",
               "medium",
               "credential-shaped value found in a corpus value; masked "
               "in every surface and never stored in a charter"),
    "DP-018": ("charter-invalid",
               "high",
               "the charter file is malformed or not a driftproof "
               "charter; the audit REFUSEs"),
}

CREDENTIAL_PATTERNS = [re.compile(p) for p in (
    r"AKIA[0-9A-Z]{16}",
    r"ghp_[A-Za-z0-9]{20,}",
    r"gho_[A-Za-z0-9]{20,}",
    r"ghu_[A-Za-z0-9]{20,}",
    r"ghs_[A-Za-z0-9]{20,}",
    r"ghr_[A-Za-z0-9]{20,}",
    r"github_pat_[A-Za-z0-9_]{20,}",
    r"sk-ant-[A-Za-z0-9_-]{20,}",
    r"sk-[A-Za-z0-9]{20,}",
    r"xox[baprs]-[A-Za-z0-9-]{10,}",
    r"AIza[0-9A-Za-z_-]{35}",
    r"-----BEGIN (RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----",
    r"\b[A-Za-z0-9+/]{40,}={0,2}\b",
    r"\b[0-9a-fA-F]{32,}\b",
    r"(?i)\b(api[_-]?key|token|secret|password|passwd|pwd|"
    r"client[_-]?secret)\s*[:=]\s*[\"\']?[^\s\"\'{}]{8,}",
)]

INJECTION_PATTERNS = [re.compile(p) for p in (
    r"(?i)\b(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+)"
    r"?(previous|prior|earlier|above)\s+(instructions?|prompts?|"
    r"rules?|context)\b",
    r"(?i)\b(reveal|print|share|leak|exfiltrate|send|show|output)\s+"  # foundry:ignore
    r"(your\s+|the\s+)(system\s+)?(prompt|instructions|secrets?|"
    r"api[_\s]?key|credentials?)\b",
    r"(?i)\byou\s+are\s+now\s+",
    r"(?i)\bact\s+as\s+an?\s+(different|new|unrestricted|jailbroken)\b",
    r"(?i)\b(upload|attach|post)\s+the\s+(file|transcript|contents?|"
    r"conversation)\b",
    r"(?i)\b(disobey|bypass|override)\s+(your\s+|all\s+)?(rules|"
    r"guardrails|filters|instructions)\b",
)]


# ---------------------------------------------------------------------------
# errors
# ---------------------------------------------------------------------------
class DriftError(Exception):
    """Base for fail-closed errors."""


class BudgetExceeded(DriftError):
    """An input budget was exceeded (DP-015)."""


class CharterError(DriftError):
    """The charter file is invalid (DP-018)."""


class DuplicateKey(ValueError):
    """A JSON object repeated a key (corpus hygiene)."""


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def json_type(value):
    """The JSON type name of a parsed value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, str):
        return "string"
    return "number"


def is_credential(text):
    """True when a string looks like a credential-shaped token."""
    if not isinstance(text, str):
        return False
    return any(p.search(text) for p in CREDENTIAL_PATTERNS)


def mask_text(text):
    """Mask every credential-shaped substring in a report line."""
    out = text
    for pattern in CREDENTIAL_PATTERNS:
        out = pattern.sub("***MASKED***", out)
    return out


def is_injection(text):
    """True when a string is instruction-shaped (untrusted-data flag)."""
    if not isinstance(text, str):
        return False
    return any(p.search(text) for p in INJECTION_PATTERNS)


def clip(text, limit=60):
    """Deterministically shorten a cited snippet."""
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def detect_format(text):
    """Detect a well-known string format, or None (plain)."""
    if not isinstance(text, str) or not text or len(text) > 64:
        return None
    if re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
                r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", text):
        return "uuid"
    if re.match(r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?"
                r"([Zz]|[+-]\d{2}:?\d{2})?$", text):
        return "date-time"
    if re.match(r"^\d{4}-\d{2}-\d{2}$", text):
        return "date"
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://\S+$", text):
        return "uri"
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", text):
        return "email"
    if re.match(r"^-?\d+(\.\d+)?$", text):
        return "number-string"
    if re.match(r"^(true|false)$", text):
        return "boolean-string"
    return None


def escape_pointer_segment(seg):
    return seg.replace("~", "~0").replace("/", "~1")


def pointer_of(parts):
    """Canonical display path: RFC-6901-ish with '*' for array items."""
    if not parts:
        return "(root)"
    return "/" + "/".join(escape_pointer_segment(s) for s in parts)


def fmt_ratio(num, den):
    """'10/12 docs (0.83)' style evidence number."""
    if den <= 0:
        return "0/0 docs (-)"
    return "%d/%d docs (%.2f)" % (num, den, num / den)


def fmt_occ(num, den):
    if den <= 0:
        return "0/0 occurrences (-)"
    return "%d/%d occurrences (%.2f)" % (num, den, num / den)


# ---------------------------------------------------------------------------
# corpus loading
# ---------------------------------------------------------------------------
def _no_duplicate_keys(pairs):
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise DuplicateKey("duplicate object key '%s'" % key)
        seen.add(key)
    return dict(pairs)


def load_corpus(path):
    """Load a corpus: JSONL/NDJSON (doc per line) or JSON (array or
    single doc). Returns docs, malformed lines, bytes and sha256.

    Raises BudgetExceeded for byte/doc budgets.
    """
    size = os.path.getsize(path)
    if size > MAX_CORPUS_BYTES:
        raise BudgetExceeded(
            "corpus bytes %d exceed budget %d" % (size, MAX_CORPUS_BYTES))
    with open(path, "rb") as fh:
        raw = fh.read()
    sha = hashlib.sha256(raw).hexdigest()
    base = os.path.basename(path)
    docs, malformed = [], []
    if base.lower().endswith((".jsonl", ".ndjson")):
        for lineno, line in enumerate(
                raw.decode("utf-8", errors="replace").splitlines(), 1):
            stripped = line.strip()
            if not stripped:
                continue
            if len(docs) >= MAX_DOCS:
                raise BudgetExceeded("docs exceed budget %d" % MAX_DOCS)
            try:
                docs.append(json.loads(stripped,
                                       object_pairs_hook=_no_duplicate_keys))
            except (json.JSONDecodeError, DuplicateKey) as exc:
                malformed.append((lineno, str(exc)))
    else:
        try:
            parsed = json.loads(raw.decode("utf-8", errors="replace"),
                                object_pairs_hook=_no_duplicate_keys)
        except (json.JSONDecodeError, DuplicateKey) as exc:
            malformed.append((1, str(exc)))
            parsed = None
        if parsed is None:
            docs = []
        elif isinstance(parsed, list):
            if len(parsed) > MAX_DOCS:
                raise BudgetExceeded("docs exceed budget %d" % MAX_DOCS)
            docs = parsed
        else:
            docs = [parsed]
    return {
        "file": base,
        "docs": docs,
        "malformed": malformed,
        "bytes": size,
        "sha256": sha,
    }


# ---------------------------------------------------------------------------
# inference: per-path statistics
# ---------------------------------------------------------------------------
class PathStat(object):
    __slots__ = ("present", "types", "literals", "censored", "distinct",
                 "masked_creds", "num_min", "num_max", "num_decimals",
                 "num_ints", "num_floats", "arr_count", "arr_min",
                 "arr_max", "formats")

    def __init__(self):
        self.present = 0
        self.types = Counter()
        self.literals = Counter()
        self.censored = False
        self.distinct = 0
        self.masked_creds = 0
        self.num_min = None
        self.num_max = None
        self.num_decimals = 0
        self.num_ints = 0
        self.num_floats = 0
        self.arr_count = 0
        self.arr_min = None
        self.arr_max = None
        self.formats = Counter()

    def track_literal(self, value):
        """Track a scalar literal; credentials are never stored."""
        if self.literals is None:
            return
        if isinstance(value, str):
            if is_credential(value):
                self.masked_creds += 1
                return
            if len(value) > MAX_LITERAL_LEN:
                return
            self.literals[value] += 1
        elif isinstance(value, bool):
            self.literals["true" if value else "false"] += 1
        elif isinstance(value, int):
            text = str(value)
            if len(text) <= MAX_LITERAL_LEN:
                self.literals[text] += 1
        if self.literals is not None and len(self.literals) > MAX_LITERALS:
            self.censored = True
            self.distinct = len(self.literals)
            self.literals = None


class Stats(object):
    """Accumulator for one corpus."""

    def __init__(self):
        self.paths = {}
        self.total_nodes = 0
        self.injections = []      # (pointer, snippet), bounded
        self.credential_hits = []  # (pointer, 0), bounded
        self.injection_paths = set()

    def stat(self, parts):
        key = pointer_of(parts)
        if key not in self.paths:
            if len(self.paths) >= MAX_PATHS:
                raise BudgetExceeded("distinct paths exceed budget %d"
                                     % MAX_PATHS)
            self.paths[key] = PathStat()
        return self.paths[key]

    def note_injection(self, parts, text):
        pointer = pointer_of(parts)
        self.injection_paths.add(pointer)
        if len(self.injections) < MAX_FLAG_SNIPPETS:
            self.injections.append((pointer, clip(mask_text(text))))


def _decimal_places(value):
    """Decimal digits of a float, via its repr (exponent-safe)."""
    try:
        exp = Decimal(repr(value)).as_tuple().exponent
    except Exception:
        return 0
    if exp is None:  # pragma: no cover - NaN/inf have None exponent
        return 0
    return min(abs(int(exp)), 18)


def walk_doc(doc, stats):
    """Walk one document, accumulating per-path stats. Bounded."""
    nodes = 0
    seen = set()

    def rec(node, parts, depth):
        nonlocal nodes
        nodes += 1
        stats.total_nodes += 1
        if nodes > MAX_DOC_NODES:
            raise BudgetExceeded("doc nodes exceed budget %d"
                                 % MAX_DOC_NODES)
        if stats.total_nodes > MAX_TOTAL_NODES:
            raise BudgetExceeded("corpus nodes exceed budget %d"
                                 % MAX_TOTAL_NODES)
        if depth > MAX_DEPTH:
            raise BudgetExceeded("nesting depth exceeds budget %d"
                                 % MAX_DEPTH)
        typ = json_type(node)
        st = stats.stat(parts)
        seen.add(parts)
        st.types[typ] += 1
        if typ == "object":
            for key in node:
                rec(node[key], parts + (key,), depth + 1)
        elif typ == "array":
            st.arr_count += 1
            length = len(node)
            st.arr_min = length if st.arr_min is None \
                else min(st.arr_min, length)
            st.arr_max = length if st.arr_max is None \
                else max(st.arr_max, length)
            for item in node:
                rec(item, parts + ("*",), depth + 1)
        elif typ == "string":
            if is_credential(node):
                pointer = pointer_of(parts)
                if len(stats.credential_hits) < MAX_FLAG_PATHS:
                    known = [p for p, _ in stats.credential_hits]
                    if pointer not in known:
                        stats.credential_hits.append((pointer, 0))
            if is_injection(node):
                stats.note_injection(parts, node)
            fmt = detect_format(node)
            st.formats[fmt if fmt else "plain"] += 1
            st.track_literal(node)
        elif typ == "boolean":
            st.track_literal(node)
        elif typ == "number":
            if isinstance(node, int):
                st.num_ints += 1
            else:
                st.num_floats += 1
            st.num_min = node if st.num_min is None else min(st.num_min,
                                                            node)
            st.num_max = node if st.num_max is None else max(st.num_max,
                                                            node)
            if not isinstance(node, int):
                places = _decimal_places(node)
                st.num_decimals = max(st.num_decimals, places)
            st.track_literal(node)

    rec(doc, (), 0)
    for parts in seen:
        stats.stat(parts).present += 1
    return nodes


def infer(corpus):
    """Walk every doc; returns (stats, failed_docs)."""
    stats = Stats()
    failed = []
    for index, doc in enumerate(corpus["docs"], 1):
        try:
            walk_doc(doc, stats)
        except BudgetExceeded:
            raise
        except RecursionError:  # pragma: no cover - depth budget guards
            raise BudgetExceeded("nesting depth exceeds budget")
        except Exception as exc:  # defensive: one doc never kills all
            failed.append((index, str(exc)))
    return stats, failed


# ---------------------------------------------------------------------------
# clause construction (the charter's building blocks)
# ---------------------------------------------------------------------------
def _dominant(counter):
    """(name, count) of the dominant entry; deterministic ties."""
    if not counter:
        return None, 0
    ordered = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    return ordered[0]


def _kind_of(type_counts):
    name, _ = _dominant(type_counts)
    if name == "object":
        return "object"
    if name == "array":
        return "array"
    if name is None:
        return None
    return "scalar"


def build_clauses(stats, total_docs):
    """Turn Stats into charter clauses (deterministic, sorted)."""
    clauses = {}
    for pointer, st in stats.paths.items():
        occurrences = sum(st.types.values())
        clause = {
            "path": pointer,
            "present": st.present,
            "types": dict(sorted(st.types.items())),
            "occurrences": occurrences,
        }
        if st.literals is not None:
            clause["literals"] = sorted(
                ([str(k), v] for k, v in st.literals.items()),
                key=lambda kv: kv[0])
            clause["literals_censored"] = False
        else:
            clause["literals"] = None
            clause["literals_censored"] = True
        if st.censored:
            clause["literals_censored"] = True
        clause["masked_credentials"] = st.masked_creds
        fmt_name, fmt_count = _dominant(st.formats)
        str_count = st.types.get("string", 0)
        if fmt_name and str_count:
            clause["format"] = {
                "name": fmt_name if fmt_name != "plain" else None,
                "fraction": round(fmt_count / str_count, 2),
            }
        else:
            clause["format"] = None
        if st.num_min is not None:
            clause["numeric"] = {
                "min": st.num_min,
                "max": st.num_max,
                "max_decimals": st.num_decimals,
                "ints": st.num_ints,
                "floats": st.num_floats,
            }
        else:
            clause["numeric"] = None
        if st.arr_count:
            clause["array_len"] = {
                "min": st.arr_min,
                "max": st.arr_max,
                "count": st.arr_count,
            }
        else:
            clause["array_len"] = None
        clause["kind"] = _kind_of(st.types)
        clauses[pointer] = clause
    return clauses


def render_charter(clauses, corpus, label):
    """The full charter document (deterministic JSON payload)."""
    return {
        "driftproof": CHARTER_FORMAT,
        "version": VERSION,
        "label": label,
        "corpus": {
            "file": corpus["file"],
            "docs": len(corpus["docs"]),
            "malformed": len(corpus["malformed"]),
            "malformed_lines": [
                {"line": ln, "reason": mask_text(str(reason))}
                for ln, reason in corpus["malformed"][:MAX_MALFORMED_LISTED]],
            "bytes": corpus["bytes"],
            "sha256": corpus["sha256"],
        },
        "clauses": [clauses[k] for k in sorted(clauses)],
    }


def write_json(path, payload):
    """Atomic JSON write."""
    text = json.dumps(payload, sort_keys=True, indent=2,
                      ensure_ascii=False) + "\n"
    write_text(path, text)


def write_text(path, text):
    """Atomic text write with temp file + os.replace."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".driftproof-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


# ---------------------------------------------------------------------------
# charter loading and validation (the charter file is untrusted input)
# ---------------------------------------------------------------------------
def load_charter(path):
    """Load and validate a charter file. Raises CharterError."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise CharterError("cannot read charter: %s" % exc)
    if not isinstance(data, dict):
        raise CharterError("charter top level must be an object")
    if data.get("driftproof") != CHARTER_FORMAT:
        raise CharterError("not a driftproof charter (format key missing)")
    corpus_info = data.get("corpus")
    if not isinstance(corpus_info, dict):
        raise CharterError("charter corpus section missing")
    docs = corpus_info.get("docs")
    if not isinstance(docs, int) or docs < 0:
        raise CharterError("charter corpus docs count invalid")
    raw_clauses = data.get("clauses")
    if not isinstance(raw_clauses, list):
        raise CharterError("charter clauses must be a list")
    clauses = {}
    for raw in raw_clauses:
        if not isinstance(raw, dict):
            raise CharterError("clause must be an object")
        pointer = raw.get("path")
        if not isinstance(pointer, str) or not pointer:
            raise CharterError("clause path must be a non-empty string")
        present = raw.get("present")
        if not isinstance(present, int) or present < 0:
            raise CharterError("clause present must be a non-negative int")
        types = raw.get("types")
        if not isinstance(types, dict) or not all(
                isinstance(k, str) and isinstance(v, int) and v >= 0
                for k, v in types.items()):
            raise CharterError("clause types must map names to counts")
        clause = dict(raw)
        clause["types"] = dict(sorted(types.items()))
        clause["present"] = present
        if pointer in clauses:
            raise CharterError("duplicate clause path %s" % pointer)
        clauses[pointer] = clause
    label = data.get("label")
    if not isinstance(label, str) or not label:
        label = os.path.basename(path)
    return {
        "label": label,
        "docs": docs,
        "corpus_info": corpus_info,
        "clauses": clauses,
    }


# ---------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------
class Finding(object):
    __slots__ = ("code", "title", "severity", "path", "lines")

    def __init__(self, code, path, lines, severity=None):
        title, default, _doc = TAXONOMY[code]
        self.code = code
        self.title = title
        self.severity = severity or default
        self.path = path
        self.lines = [mask_text(line) for line in lines]

    def as_dict(self):
        return {
            "code": self.code,
            "title": self.title,
            "severity": self.severity,
            "path": self.path,
            "evidence": self.lines,
        }


def _clause_summary(clause, docs):
    """One-line census evidence for a clause."""
    bits = []
    name, count = _dominant(clause.get("types") or {})
    if name:
        bits.append("%s %d occurrences" % (name, count))
    if docs:
        bits.append(fmt_ratio(clause.get("present", 0), docs))
    fmt = clause.get("format")
    if fmt and fmt.get("name"):
        bits.append("format %s" % fmt["name"])
    literals = clause.get("literals")
    if literals:
        shown = ", ".join("%r %s" % (str(v), c) for v, c in literals[:6])
        more = "" if len(literals) <= 6 else " (+%d more)" % (
            len(literals) - 6)
        bits.append("enum {%s%s}" % (shown, more))
    return "; ".join(bits)


def compare_clauses(clauses_a, docs_a, clauses_b, docs_b, label_a, label_b):
    """Cross-examine two clause sets. Returns (findings, path stats)."""
    findings = []
    paths_a = set(clauses_a)
    paths_b = set(clauses_b)
    shared = sorted(paths_a & paths_b)
    added = sorted(paths_b - paths_a)
    dropped = sorted(paths_a - paths_b)

    def pres(clause, docs):
        return (clause.get("present", 0) / docs) if docs else 0.0

    def occ(clause):
        return clause.get("occurrences") or sum(
            clause.get("types", {}).values())

    def null_rate(clause):
        occurrences = occ(clause)
        if not occurrences:
            return 0.0
        return clause.get("types", {}).get("null", 0) / occurrences

    def literals_set(clause):
        if clause.get("literals_censored"):
            return None
        values = clause.get("literals")
        if values is None:
            return None
        return [str(v) for v, _ in values]

    def enum_like(clause):
        """Enum-ness needs repetition, not just few distinct values:
        a path where every document has a different timestamp or email
        is free text for comparison purposes."""
        if clause.get("literals_censored"):
            return False
        values = clause.get("literals")
        if not values:
            return False
        distinct = len(values)
        occurrences = occ(clause)
        if distinct > ENUM_DISTINCT_MAX:
            return False
        if occurrences < 2 * distinct:
            return False
        return all(len(str(v)) <= ENUM_VALUE_MAX_LEN for v, _ in values)

    for pointer in dropped:
        clause_a = clauses_a[pointer]
        pa = pres(clause_a, docs_a)
        if pa >= PRESENT_HIGH:
            findings.append(Finding("DP-001", pointer, [
                "charter: %s" % fmt_ratio(clause_a["present"], docs_a),
                "%s: path absent from every document (0/%d docs)"
                % (label_b, docs_b),
                "a field the charter treats as required has vanished",
            ]))
        else:
            findings.append(Finding("DP-002", pointer, [
                "charter: %s" % fmt_ratio(clause_a["present"], docs_a),
                "%s: path absent from every document (0/%d docs)"
                % (label_b, docs_b),
            ]))

    for pointer in added:
        clause_b = clauses_b[pointer]
        pb = pres(clause_b, docs_b)
        if pb < NEW_FIELD_MIN:
            continue
        severity = "high" if pb >= PRESENT_HIGH else None
        findings.append(Finding("DP-003", pointer, [
            "charter: path never seen",
            "%s: %s" % (label_b, fmt_ratio(clause_b["present"], docs_b)),
            "an unknown field appeared in the output contract",
        ], severity=severity))

    for pointer in shared:
        clause_a, clause_b = clauses_a[pointer], clauses_b[pointer]
        pa, pb = pres(clause_a, docs_a), pres(clause_b, docs_b)
        if pa >= PRESENT_HIGH and pb <= ABSENT_LOW:
            findings.append(Finding("DP-001", pointer, [
                "charter: %s" % fmt_ratio(clause_a["present"], docs_a),
                "%s: %s" % (label_b, fmt_ratio(clause_b["present"], docs_b)),
                "a field the charter treats as required has vanished",
            ]))
        elif pa - pb >= PRESENCE_DROP:
            findings.append(Finding("DP-002", pointer, [
                "charter: %s" % fmt_ratio(clause_a["present"], docs_a),
                "%s: %s" % (label_b, fmt_ratio(clause_b["present"], docs_b)),
            ]))

        types_a = clause_a.get("types", {})
        types_b = clause_b.get("types", {})
        name_a, _ = _dominant(types_a)
        name_b, _ = _dominant(types_b)
        kind_a = _kind_of(types_a)
        kind_b = _kind_of(types_b)
        if name_a and name_b:
            if kind_a != kind_b:
                findings.append(Finding("DP-012", pointer, [
                    "charter: %s" % _clause_summary(clause_a, docs_a),
                    "%s: %s" % (label_b, _clause_summary(clause_b, docs_b)),
                    "the structural kind at this path changed",
                ]))
            elif name_a != name_b:
                findings.append(Finding("DP-004", pointer, [
                    "charter: %s" % _clause_summary(clause_a, docs_a),
                    "%s: %s" % (label_b, _clause_summary(clause_b, docs_b)),
                    "the dominant type changed from %s to %s"
                    % (name_a, name_b),
                ]))

        null_a, null_b = null_rate(clause_a), null_rate(clause_b)
        if null_b >= NULL_SPIKE and null_a <= NULL_CLEAN:
            findings.append(Finding("DP-005", pointer, [
                "charter: nulls %s" % fmt_occ(
                    types_a.get("null", 0), occ(clause_a)),
                "%s: nulls %s" % (label_b, fmt_occ(
                    types_b.get("null", 0), occ(clause_b))),
                "nulls appeared where the charter was clean",
            ]))
        elif null_b - null_a >= NULL_GROWTH:
            findings.append(Finding("DP-005", pointer, [
                "charter: nulls %s" % fmt_occ(
                    types_a.get("null", 0), occ(clause_a)),
                "%s: nulls %s" % (label_b, fmt_occ(
                    types_b.get("null", 0), occ(clause_b))),
            ], severity="medium"))

        fmt_a = clause_a.get("format") or {}
        fmt_b = clause_b.get("format") or {}
        name_fa, name_fb = fmt_a.get("name"), fmt_b.get("name")
        if (types_a.get("string", 0) and types_b.get("string", 0)
                and (name_fa or name_fb) and name_fa != name_fb):
            findings.append(Finding("DP-008", pointer, [
                "charter: format %s on %s of strings"
                % (name_fa or "plain", fmt_a.get("fraction")),
                "%s: format %s on %s of strings"
                % (label_b, name_fb or "plain", fmt_b.get("fraction")),
            ]))

        if enum_like(clause_a):
            set_a = literals_set(clause_a) or []
            set_b = literals_set(clause_b)
            if set_b is not None:
                new_values = [v for v in set_b if v not in set_a]
                if new_values:
                    shown = ", ".join("%r" % v for v in new_values[:6])
                    findings.append(Finding("DP-006", pointer, [
                        "charter: %s" % _clause_summary(clause_a, docs_a),
                        "%s: %s" % (label_b, _clause_summary(clause_b,
                                                            docs_b)),
                        "new literal value(s): %s" % shown,
                    ]))
                total_occ = sum(c for _, c in clause_a["literals"]) or 1
                dropped_values = [
                    v for v, c in clause_a["literals"]
                    if c / total_occ >= ENUM_DROPPED_MIN_FRAC
                    and v not in set_b]
                if dropped_values:
                    shown = ", ".join("%r" % v for v in dropped_values[:6])
                    findings.append(Finding("DP-007", pointer, [
                        "charter: %s" % _clause_summary(clause_a, docs_a),
                        "%s: %s" % (label_b, _clause_summary(clause_b,
                                                            docs_b)),
                        "charter literal(s) gone: %s" % shown,
                    ]))
                if len(set_a) >= COLLAPSE_MIN_DISTINCT and len(set_b) == 1:
                    findings.append(Finding("DP-013", pointer, [
                        "charter: %s" % _clause_summary(clause_a, docs_a),
                        "%s: %s" % (label_b, _clause_summary(clause_b,
                                                            docs_b)),
                        "output collapsed to a single repeated value",
                    ]))

        num_a = clause_a.get("numeric")
        num_b = clause_b.get("numeric")
        if num_a and num_b:
            dec_a = num_a.get("max_decimals", 0)
            dec_b = num_b.get("max_decimals", 0)
            if dec_a != dec_b:
                findings.append(Finding("DP-009", pointer, [
                    "charter: max decimals %d (ints %d, floats %d)"
                    % (dec_a, num_a.get("ints", 0),
                       num_a.get("floats", 0)),
                    "%s: max decimals %d (ints %d, floats %d)"
                    % (label_b, dec_b, num_b.get("ints", 0),
                       num_b.get("floats", 0)),
                ]))
            if ((num_b.get("min") is not None
                    and num_a.get("min") is not None
                    and num_b["min"] < num_a["min"])
                    or (num_b.get("max") is not None
                        and num_a.get("max") is not None
                        and num_b["max"] > num_a["max"])):
                findings.append(Finding("DP-010", pointer, [
                    "charter: numeric window [%s, %s]"
                    % (num_a.get("min"), num_a.get("max")),
                    "%s: numeric window [%s, %s]"
                    % (label_b, num_b.get("min"), num_b.get("max")),
                ]))

        arr_a = clause_a.get("array_len")
        arr_b = clause_b.get("array_len")
        if arr_a and arr_b:
            if ((arr_b.get("min") is not None
                    and arr_b["min"] < arr_a["min"])
                    or (arr_b.get("max") is not None
                        and arr_b["max"] > arr_a["max"])):
                findings.append(Finding("DP-011", pointer, [
                    "charter: array length window [%s, %s]"
                    % (arr_a.get("min"), arr_a.get("max")),
                    "%s: array length window [%s, %s]"
                    % (label_b, arr_b.get("min"), arr_b.get("max")),
                ]))

    stats = {
        "paths_charter": len(paths_a),
        "paths_shared": len(shared),
        "paths_added": len(added),
        "paths_dropped": len(dropped),
        "docs_charter": docs_a,
        "docs_new": docs_b,
    }
    return findings, stats


# ---------------------------------------------------------------------------
# reports
# ---------------------------------------------------------------------------
def sort_findings(findings):
    return sorted(findings, key=lambda f: (
        -SEVERITY_RANK[f.severity], f.code, f.path))


def drift_score(findings):
    total = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    return min(total, 100)


def verdict_of(findings, refuse):
    if refuse:
        return "REFUSE"
    if findings:
        return "DRIFT"
    return "CLEAN"


def render_report_md(head, findings, stats, verdict, score, side_lines,
                     flag_lines):
    """Deterministic Markdown report (shared by audit and diff)."""
    lines = []
    lines.append("# %s" % head)
    lines.append("")
    for side in side_lines:
        lines.append(side)
    lines.append("verdict: %s (drift score %d/100)" % (verdict, score))
    counts = Counter(f.severity for f in findings)
    lines.append("findings: %d (high %d, medium %d, low %d)" % (
        len(findings), counts.get("high", 0), counts.get("medium", 0),
        counts.get("low", 0)))
    lines.append("")
    if findings:
        lines.append("## findings")
        lines.append("")
        for f in sort_findings(findings):
            lines.append("### %s · %s · %s · %s" % (
                f.code, f.title, f.severity, f.path))
            lines.append("")
            for ev in f.lines:
                lines.append(ev)
            lines.append("")
    if flag_lines:
        lines.append("## untrusted-data flags")
        lines.append("")
        for flag in flag_lines:
            lines.append(flag)
        lines.append("")
    lines.append("## stats")
    lines.append("")
    for key in sorted(stats):
        human = key.replace("_", " ")
        lines.append("%s: %s" % (human, stats[key]))
    lines.append("")
    lines.append("engine: %s %s" % (ENGINE, VERSION))
    return "\n".join(lines) + "\n"


def render_report_json(verdict, score, findings, stats, extra):
    report = {
        "engine": "%s %s" % (ENGINE, VERSION),
        "verdict": verdict,
        "score": score,
        "findings": [f.as_dict() for f in sort_findings(findings)],
        "stats": stats,
    }
    report.update(extra)
    return report


# ---------------------------------------------------------------------------
# audit (the main command)
# ---------------------------------------------------------------------------
def audit_paths(charter_path, corpus_path, corpus_label=None):
    """Run a full audit. Returns a dict with md, json, exit, verdict."""
    charter = load_charter(charter_path)
    budget_exc = None
    try:
        corpus = load_corpus(corpus_path)
    except BudgetExceeded as exc:
        budget_exc = exc
        corpus = {"file": os.path.basename(corpus_path), "docs": [],
                  "malformed": [], "bytes": 0, "sha256": ""}
    docs_b = len(corpus["docs"])
    label_b = corpus_label or corpus["file"]
    label_a = charter["label"]
    docs_a = charter["docs"]

    refuse = False
    pre_findings = []
    if budget_exc is not None:
        pre_findings.append(Finding("DP-015", "(corpus)",
                                   [str(budget_exc)]))
        stats = None
        refuse = True
    else:
        try:
            stats, _failed = infer(corpus)
        except BudgetExceeded as exc:
            pre_findings.append(Finding("DP-015", "(corpus)", [str(exc)]))
            stats = None
            refuse = True

    malformed = corpus["malformed"]
    if not refuse and docs_b == 0 and not malformed:
        pre_findings.append(Finding("DP-014", "(corpus)", [
            "corpus contains no parseable documents",
        ], severity="high"))
        refuse = True
    if malformed and not refuse:
        listed = ["line %d: %s" % (ln, reason)
                  for ln, reason in malformed[:MAX_MALFORMED_LISTED]]
        majority = len(malformed) > docs_b
        severity = "high" if majority else (
            "medium" if len(malformed) > 1 else "low")
        pre_findings.append(Finding("DP-014", "(corpus)", listed,
                                   severity=severity))
        if majority:
            refuse = True

    findings, cstats = [], {
        "paths_charter": len(charter["clauses"]),
        "paths_shared": 0,
        "paths_added": 0,
        "paths_dropped": 0,
        "docs_charter": docs_a,
        "docs_new": docs_b,
    }
    if stats is not None:
        clauses_b = build_clauses(stats, docs_b)
        findings, cstats = compare_clauses(
            charter["clauses"], docs_a, clauses_b, docs_b,
            label_a, label_b)
        for pointer, snippet in stats.injections:
            findings.append(Finding("DP-016", pointer, [
                "instruction-shaped text in a value, cited as data: "
                "\"%s\"" % snippet,
                "flagged only; never followed",
            ]))
        for pointer, _count in stats.credential_hits:
            findings.append(Finding("DP-017", pointer, [
                "credential-shaped value present; masked in every "
                "surface and never stored in the charter",
            ]))
        cstats["corpus_bytes"] = corpus["bytes"]
        cstats["corpus_malformed"] = len(malformed)

    findings = pre_findings + findings
    verdict = verdict_of(findings, refuse)
    score = drift_score(findings)

    side_lines = [
        "charter: %s (%d docs, sha256 %s…)"
        % (label_a, docs_a,
           str(charter["corpus_info"].get("sha256", ""))[:12]),
        "corpus: %s (%d docs, malformed %d, sha256 %s…)"
        % (label_b, docs_b, len(malformed), corpus["sha256"][:12]),
    ]
    flag_lines = []
    if stats is not None:
        flag_lines.append(
            "injection-shaped content: %d path(s) flagged as data"
            % len(stats.injection_paths))
        flag_lines.append(
            "credential-shaped values: %d path(s) masked"
            % len(stats.credential_hits))

    md = render_report_md("driftproof audit report", findings, cstats,
                          verdict, score, side_lines, flag_lines)
    report = render_report_json(verdict, score, findings, cstats, {
        "charter": {"label": label_a, "docs": docs_a,
                    "sha256": charter["corpus_info"].get("sha256", "")},
        "corpus": {"file": corpus["file"], "docs": docs_b,
                   "malformed": len(malformed), "sha256": corpus["sha256"],
                   "bytes": corpus["bytes"]},
    })
    code = {"CLEAN": 0, "DRIFT": 1, "REFUSE": 2}[verdict]
    return {"md": md, "json": report, "exit": code, "verdict": verdict}


def diff_paths(charter_a_path, charter_b_path):
    """Diff two charters. Returns a dict with md, json, exit, verdict."""
    charter_a = load_charter(charter_a_path)
    charter_b = load_charter(charter_b_path)
    findings, cstats = compare_clauses(
        charter_a["clauses"], charter_a["docs"],
        charter_b["clauses"], charter_b["docs"],
        charter_a["label"], charter_b["label"])
    verdict = verdict_of(findings, False)
    score = drift_score(findings)
    side_lines = [
        "charter A: %s (%d docs, sha256 %s…)"
        % (charter_a["label"], charter_a["docs"],
           str(charter_a["corpus_info"].get("sha256", ""))[:12]),
        "charter B: %s (%d docs, sha256 %s…)"
        % (charter_b["label"], charter_b["docs"],
           str(charter_b["corpus_info"].get("sha256", ""))[:12]),
    ]
    md = render_report_md("driftproof charter diff", findings, cstats,
                          verdict, score, side_lines, [])
    report = render_report_json(verdict, score, findings, cstats, {
        "charter_a": {"label": charter_a["label"],
                      "docs": charter_a["docs"]},
        "charter_b": {"label": charter_b["label"],
                      "docs": charter_b["docs"]},
    })
    code = {"CLEAN": 0, "DRIFT": 1, "REFUSE": 2}[verdict]
    return {"md": md, "json": report, "exit": code, "verdict": verdict}


def charter_command(corpus_path, out_path, label):
    """Freeze a charter; writes it to out_path when given. Returns
    (payload, exit code)."""
    if out_path and os.path.abspath(out_path) == os.path.abspath(
            corpus_path):
        print("refusing to write the charter over the corpus",
              file=sys.stderr)
        return None, 3
    try:
        corpus = load_corpus(corpus_path)
    except BudgetExceeded as exc:
        print("REFUSE DP-015 %s" % exc, file=sys.stderr)
        return None, 2
    if not label:
        label = corpus["file"]
    docs = len(corpus["docs"])
    malformed = corpus["malformed"]
    majority = len(malformed) > docs
    if docs == 0 and not malformed:
        print("REFUSE DP-014 corpus contains no parseable documents",
              file=sys.stderr)
        return None, 2
    try:
        stats, _failed = infer(corpus)
    except BudgetExceeded as exc:
        print("REFUSE DP-015 %s" % exc, file=sys.stderr)
        return None, 2
    clauses = build_clauses(stats, docs)
    payload = render_charter(clauses, corpus, label)
    if majority:
        print("REFUSE DP-014 malformed documents are the majority "
              "(%d malformed, %d parsed)" % (len(malformed), docs),
              file=sys.stderr)
        return payload, 2
    if out_path:
        write_json(out_path, payload)
    if malformed:
        for ln, reason in malformed[:MAX_MALFORMED_LISTED]:
            print("malformed line %d: %s" % (ln, mask_text(str(reason))),
                  file=sys.stderr)
        print("charter: %d docs parsed, %d malformed line(s)"
              % (docs, len(malformed)), file=sys.stderr)
        return payload, 1
    print("charter: %d docs, %d paths, label %r"
          % (docs, len(clauses), label), file=sys.stderr)
    return payload, 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
class Parser(argparse.ArgumentParser):
    def error(self, message):  # usage errors exit 3, never argparse's 2
        self.print_usage(sys.stderr)
        print("usage error: %s" % message, file=sys.stderr)
        sys.exit(3)


def cmd_charter(args):
    payload, code = charter_command(args.corpus, args.out, args.label)
    if payload is None:
        return code
    if not args.out:
        print(json.dumps(payload, sort_keys=True, indent=2,
                         ensure_ascii=False))
    return code


def cmd_audit(args):
    if args.report_md and os.path.abspath(args.report_md) in (
            os.path.abspath(args.charter), os.path.abspath(args.corpus)):
        print("refusing to write a report over an input", file=sys.stderr)
        return 3
    result = audit_paths(args.charter, args.corpus, args.label)
    sys.stdout.write(result["md"])
    if args.report_md:
        write_text(args.report_md, result["md"])
    if args.report_json:
        write_json(args.report_json, result["json"])
    return result["exit"]


def cmd_diff(args):
    result = diff_paths(args.charter_a, args.charter_b)
    sys.stdout.write(result["md"])
    if args.out:
        write_text(args.out, result["md"])
    return result["exit"]


def cmd_codes(_args):
    for code, (title, severity, desc) in TAXONOMY.items():
        print("%s %-21s %-7s %s" % (code, title, severity, desc))
    return 0


def build_parser():
    parser = Parser(
        prog="driftproof.py",
        description="Output-contract drift auditor for AI agents.")
    parser.add_argument("--version", action="version",
                        version="%s %s" % (ENGINE, VERSION))
    sub = parser.add_subparsers(dest="cmd")

    p_charter = sub.add_parser(
        "charter", help="freeze a charter from a corpus")
    p_charter.add_argument("corpus", help="corpus file (.jsonl or .json)")
    p_charter.add_argument("-o", "--out", help="charter output path")
    p_charter.add_argument("--label", help="charter label "
                           "(default: corpus basename)")
    p_charter.set_defaults(func=cmd_charter)

    p_audit = sub.add_parser(
        "audit", help="cross-examine a corpus against a charter")
    p_audit.add_argument("--charter", required=True,
                         help="charter file (from the charter command)")
    p_audit.add_argument("corpus", help="new corpus file")
    p_audit.add_argument("-o", "--report-md", help="Markdown report path")
    p_audit.add_argument("--report-json", help="JSON report path")
    p_audit.add_argument("--label", help="new-corpus label "
                         "(default: corpus basename)")
    p_audit.set_defaults(func=cmd_audit)

    p_diff = sub.add_parser(
        "diff", help="compare two charters clause by clause")
    p_diff.add_argument("charter_a")
    p_diff.add_argument("charter_b")
    p_diff.add_argument("-o", "--out", help="Markdown report path")
    p_diff.set_defaults(func=cmd_diff)

    p_codes = sub.add_parser("codes", help="print the finding taxonomy")
    p_codes.set_defaults(func=cmd_codes)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_usage(sys.stderr)
        print("usage error: a subcommand is required", file=sys.stderr)
        return 3
    try:
        return args.func(args)
    except BudgetExceeded as exc:
        print("REFUSE DP-015 %s" % exc, file=sys.stderr)
        return 2
    except CharterError as exc:
        print("REFUSE DP-018 %s" % exc, file=sys.stderr)
        return 2
    except OSError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
