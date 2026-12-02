"""Static RSA field completeness and dependency accounting."""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path, PurePosixPath

from .context_recovery import BIN_DECLARATION, COMMAND_START, _decode_doc, documented_script_lines, verified_source

RSA_SUFFIXES = {".sh", ".py", ".js"}
KNOWN_EXECUTABLE_NAMES = frozenset({"curl", "sw_vers", "uname", "ping", "git", "df", "du", "jq", "find", "sysctl"})
PLAIN_BIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_+.-]{0,63}")
INVOKE = re.compile(r"^\s*(?:\$\s+)?(?:python3?\s+|bash\s+|sh\s+|node\s+|(?=\./))")


def dependency_grade(value):
    if not isinstance(value, str) or not value.strip():
        return "MALFORMED"
    if not PLAIN_BIN.fullmatch(value) or value in {".", ".."}:
        return "UNSAFE_OR_COMPOUND_REFERENCE"
    if value in KNOWN_EXECUTABLE_NAMES:
        return "DOCUMENTED_KNOWN_CLI_UNVERIFIED_AVAILABILITY"
    return "UNRECOGNIZED_PLAIN_NAME"


def _relative_script(value):
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        return False
    path = PurePosixPath(value)
    return (not path.is_absolute() and ".." not in path.parts and path.as_posix() == value
            and path.suffix in RSA_SUFFIXES)


def audit_case_completeness(case, inventory, files, source_root, allowed_bins):
    case_id = case["case_id"]
    inventory_by_rel = {}
    for row in inventory:
        rel = row["relative_path"]
        file = files.get(rel)
        if (row["case_id"] != case_id or file is None or file["case_id"] != case_id
                or file["file_sha256"] != row["file_sha256"] or rel in inventory_by_rel):
            raise ValueError("cross-case or inconsistent inventory row")
        inventory_by_rel[rel] = row

    doc = inventory_by_rel.get("SKILL.md")
    text, doc_state = "", "SOURCE_MISSING"
    if doc:
        doc_state, data = verified_source(source_root, doc)
        if data is not None:
            try:
                text = _decode_doc(data)
            except UnicodeDecodeError:
                doc_state = "DECODE_ERROR"
    candidates, excluded = [], []
    for rel, row in sorted(inventory_by_rel.items(), key=lambda item: Path(item[0])):
        if PurePosixPath(rel).suffix not in RSA_SUFFIXES:
            continue
        if not _relative_script(rel):
            excluded.append({"file_node_id": files[rel]["node_id"], "reason": "INVALID_PATH"})
            continue
        state, _ = verified_source(source_root, row)
        if state not in {"VERIFIED", "VERIFIED_OVER_PARSE_LIMIT"}:
            excluded.append({"file_node_id": files[rel]["node_id"], "reason": state})
            continue
        candidates.append({"file_node_id": files[rel]["node_id"], "relative_path": rel,
                           "file_sha256": row["file_sha256"], "existing_script": "EXISTING_SCRIPT",
                           "documented_invocation": [], "verified_call_relation": "UNKNOWN"})
    scripts = {entry["relative_path"]: entry for entry in candidates}
    lines = text.splitlines()
    for rel, line in sorted(set(documented_script_lines(text, scripts))):
        raw = lines[line - 1]
        snippets = [raw, *re.findall(r"`([^`]+)`", raw)]
        if any(INVOKE.match(snippet)
               and (command := COMMAND_START.match(snippet))
               and command["path"].removeprefix("./") == rel for snippet in snippets):
            scripts[rel]["documented_invocation"].append({
                "status": "DOCUMENTED_INVOCATION", "file_node_id": files["SKILL.md"]["node_id"],
                "file_sha256": doc["file_sha256"], "line": line,
            })

    rejected_dependency_rows = []
    for item in case["required_context_candidates"]:
        ref = item["evidence"]
        line = ref["line_start"]
        if (not doc or ref["file_node_id"] != files["SKILL.md"]["node_id"]
                or ref["file_sha256"] != doc["file_sha256"] or not 1 <= line <= len(lines)):
            raise ValueError("invalid dependency anchor")
        match = BIN_DECLARATION.search(lines[line - 1])
        if not match:
            raise ValueError("missing dependency declaration")
        for index, value in enumerate(json.loads(match[1])):
            if isinstance(value, str) and value in allowed_bins:
                continue
            category = dependency_grade(value)
            rejected_dependency_rows.append({
                "declaration_index": index, "evidence": ref, "grade": category,
                "name": value if category == "DOCUMENTED_KNOWN_CLI_UNVERIFIED_AVAILABILITY" else None,
                "value_sha256": hashlib.sha256(json.dumps(value, ensure_ascii=False).encode()).hexdigest(),
                "exported": False,
            })
    return {
        "case_id": case_id, "script_inventory": candidates,
        "rsa_compatible_prefix_file_ids": [row["file_node_id"] for row in candidates[:6]],
        "excluded_scripts": excluded, "dependency_audit": rejected_dependency_rows,
        "document_status": doc_state,
    }


def completeness_counts(audits):
    return {
        "cases": len(audits),
        "cases_with_existing_script": sum(bool(a["script_inventory"]) for a in audits),
        "existing_script_count": sum(len(a["script_inventory"]) for a in audits),
        "cases_with_documented_invocation": sum(any(r["documented_invocation"] for r in a["script_inventory"])
                                                for a in audits),
        "verified_execution_target_cases": sum(bool(a["rsa_compatible_prefix_file_ids"]) for a in audits),
        "verified_call_relation_cases": 0,
        "dependency_audit_grades": dict(Counter(r["grade"] for a in audits for r in a["dependency_audit"])),
        "excluded_scripts": sum(len(a["excluded_scripts"]) for a in audits),
    }
