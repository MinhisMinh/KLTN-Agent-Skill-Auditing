"""Read-only Runtime Skill Audit inventory and MG1 adapter."""
from __future__ import annotations

import csv
import hashlib
import json
import os
import platform
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .contracts import versioned_stable_id
from .mg1_language_registry import LanguageRegistry
from .mg1_multilang_contracts import CALLSITE_SCHEMA
from .mg1_multilang_operations import callsite_row
from .mg1_security_contracts import (
    ARGUMENT_FACT_SCHEMA, ARGUMENT_FACT_SCHEMA_V1, BINDING_FACT_SCHEMA, REFERENCE_FACT_SCHEMA,
    RSA_AST_ENTITY_SCHEMA, RSA_EVALUATION_SCHEMA, RSA_FILE_COVERAGE_SCHEMA,
    RSA_INVENTORY_SCHEMA, SCHEMA_VERSION, SCHEMA_VERSION_V1, SUPPORTED_SCHEMA_VERSIONS,
    TARGET_FACT_SCHEMA, TOOL_VERSION,
)
from .mg1_security_structure import (
    Location, argument_fact_id_v2, binding_fact_id_v2, extract_security_structure,
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""): digest.update(block)
    return digest.hexdigest()


def _stable(kind: str, *parts: str) -> str:
    return hashlib.sha256(("rsa_mg1_v1\0" + kind + "\0" + "\0".join(parts)).encode()).hexdigest()


def _json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _table(path: Path, rows: list[dict[str, Any]], schema: pa.Schema) -> None:
    pq.write_table(pa.Table.from_pylist(rows, schema=schema), path, compression="zstd")


def _csv(path: Path, rows: list[dict[str, Any]], columns: list[str]) -> None:
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns); writer.writeheader(); writer.writerows(rows)


def _new_output(path: Path, *protected: Path) -> Path:
    resolved = path.expanduser().resolve()
    if resolved.exists(): raise FileExistsError(f"refusing to overwrite output: {resolved}")
    for item in protected:
        root = item.expanduser().resolve()
        if resolved == root or root in resolved.parents:
            raise ValueError(f"output must not be inside protected input: {root}")
    resolved.mkdir(parents=True)
    return resolved


def _category(path: Path) -> str:
    ext = path.suffix.casefold()
    if ext in {".py", ".sh", ".bash", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}: return "code"
    if ext in {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf"}: return "config"
    return "document" if ext in {".md", ".txt", ".rst", ".html"} else "other"


def _walk_files(root: Path) -> tuple[list[Path], list[dict[str, str]]]:
    files: list[Path] = []; skipped: list[dict[str, str]] = []; stack = [root]
    while stack:
        current = stack.pop()
        with os.scandir(current) as entries:
            for entry in sorted(entries, key=lambda item: item.name, reverse=True):
                candidate = Path(entry.path)
                rel = candidate.relative_to(root).as_posix()
                if entry.is_symlink():
                    skipped.append({"relative_path": rel, "reason": "symlink_not_followed"}); continue
                if entry.is_dir(follow_symlinks=False): stack.append(candidate)
                elif entry.is_file(follow_symlinks=False): files.append(candidate)
                else: skipped.append({"relative_path": rel, "reason": "unsupported_filesystem_entry"})
    return sorted(files, key=lambda item: item.relative_to(root).as_posix()), sorted(skipped, key=lambda row: row["relative_path"])


def inventory_rsa_dataset(dataset_root: Path, output_dir: Path) -> dict[str, Any]:
    dataset_root = dataset_root.expanduser().resolve()
    if not dataset_root.is_dir(): raise FileNotFoundError(f"RSA dataset root does not exist: {dataset_root}")
    skills_root = dataset_root / "data" / "skills"
    class_dirs = [(name, skills_root / name) for name in ("benign", "malicious")]
    missing = [str(path) for _, path in class_dirs if not path.is_dir()]
    if missing: raise FileNotFoundError("RSA class directories not found: " + ", ".join(missing))
    output = _new_output(output_dir, dataset_root)
    rows: list[dict[str, Any]] = []; eval_rows: list[dict[str, Any]] = []; skipped: list[dict[str, str]] = []
    for class_name, class_dir in class_dirs:
        for entry in sorted(class_dir.iterdir(), key=lambda item: item.name):
            rel_entry = entry.relative_to(dataset_root).as_posix()
            if entry.is_symlink():
                skipped.append({"relative_path": rel_entry, "reason": "skill_symlink_not_followed"}); continue
            if not entry.is_dir():
                skipped.append({"relative_path": rel_entry, "reason": "non_directory_skill_entry"}); continue
            skill_id = _stable("skill", rel_entry); case_id = f"rsa_{skill_id[:24]}"
            files, local_skips = _walk_files(entry)
            skipped.extend({"relative_path": f"{rel_entry}/{item['relative_path']}", "reason": item["reason"]} for item in local_skips)
            has_skill = any(path.relative_to(entry).as_posix().casefold() == "skill.md" for path in files)
            eval_rows.append({"case_id": case_id, "skill_id": skill_id, "dataset_class": class_name})
            for path in files:
                relative = path.relative_to(entry).as_posix()
                rows.append({"case_id": case_id, "skill_id": skill_id, "relative_path": relative,
                    "dataset_relative_path": path.relative_to(dataset_root).as_posix(), "file_sha256": _sha256(path),
                    "size_bytes": path.stat().st_size, "extension": path.suffix.casefold(),
                    "file_category": _category(path), "has_skill_md": has_skill,
                    "inventory_status": "ok" if has_skill else "missing_skill_md"})
    rows.sort(key=lambda row: (row["case_id"], row["relative_path"])); eval_rows.sort(key=lambda row: row["case_id"])
    _table(output / "files.parquet", rows, RSA_INVENTORY_SCHEMA)
    _table(output / "evaluation_metadata.parquet", eval_rows, RSA_EVALUATION_SCHEMA)
    _csv(output / "skipped_paths.csv", skipped, ["relative_path", "reason"])
    tree_hash = hashlib.sha256("".join(f"{r['case_id']}\0{r['relative_path']}\0{r['file_sha256']}\n" for r in rows).encode()).hexdigest()
    manifest = {"schema_version": "rsa_inventory_v1", "tool_version": TOOL_VERSION,
        "created_at_utc": datetime.now(timezone.utc).isoformat(), "dataset_root": str(dataset_root),
        "dataset_tree_sha256": tree_hash, "skill_count": len(eval_rows), "file_count": len(rows),
        "skills_missing_skill_md": sum(not any(r["case_id"] == e["case_id"] and r["has_skill_md"] for r in rows) for e in eval_rows),
        "skipped_path_count": len(skipped), "outputs": {name: _sha256(output / name) for name in
        ("files.parquet", "evaluation_metadata.parquet", "skipped_paths.csv")}}
    _json(output / "inventory_manifest.json", manifest)
    return manifest


def _load_inventory(inventory_dir: Path) -> tuple[Path, list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    root = inventory_dir.expanduser().resolve(); manifest_path = root / "inventory_manifest.json"
    if not manifest_path.is_file(): raise FileNotFoundError(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != "rsa_inventory_v1": raise ValueError("unsupported RSA inventory schema")
    for name, expected in manifest.get("outputs", {}).items():
        if _sha256(root / name) != expected: raise ValueError(f"RSA inventory hash mismatch: {name}")
    dataset_root = Path(manifest["dataset_root"]).resolve()
    if not dataset_root.is_dir(): raise FileNotFoundError(f"RSA dataset root from inventory does not exist: {dataset_root}")
    return dataset_root, pq.read_table(root / "files.parquet").to_pylist(), pq.read_table(root / "evaluation_metadata.parquet").to_pylist(), manifest


def _ast_id(case_id: str, path: str, sha: str, parser: str, ordinal: int, entity: Any) -> str:
    return versioned_stable_id("rsa_mg1_ast_v1", "node", case_id=case_id, relative_path=path,
        file_sha256=sha, parser_name=parser, ordinal=ordinal, native_kind=entity.native_kind,
        line_start=entity.span.line_start, column_start=entity.span.column_start)


def build_mg1_rsa(*, inventory_dir: Path, mode: str, output_dir: Path, limit_per_class: int | None = None,
                  max_source_bytes: int = 16_777_216) -> dict[str, Any]:
    if mode not in {"baseline", "extended"}: raise ValueError("mode must be baseline or extended")
    if limit_per_class is not None and limit_per_class <= 0: raise ValueError("limit_per_class must be positive")
    started = time.perf_counter(); dataset_root, inventory, eval_rows, inv_manifest = _load_inventory(inventory_dir)
    output = _new_output(output_dir, dataset_root, inventory_dir)
    selected: set[str]
    if limit_per_class is None: selected = {str(row["case_id"]) for row in eval_rows}
    else:
        by_class: dict[str, list[str]] = defaultdict(list)
        for row in eval_rows: by_class[str(row["dataset_class"])].append(str(row["case_id"]))
        selected = {case for values in by_class.values() for case in sorted(values)[:limit_per_class]}
    registry = LanguageRegistry(); ast_rows: list[dict[str, Any]] = []; calls: list[dict[str, Any]] = []
    arguments: list[dict[str, Any]] = []; targets: list[dict[str, Any]] = []; bindings: list[dict[str, Any]] = []; references: list[dict[str, Any]] = []
    coverage: list[dict[str, Any]] = []
    for row in sorted((r for r in inventory if str(r["case_id"]) in selected), key=lambda r: (r["case_id"], r["relative_path"])):
        case_id = str(row["case_id"]); rel = str(row["relative_path"]); sha = str(row["file_sha256"])
        path = dataset_root / str(row["dataset_relative_path"])
        status = "unsupported"; language: str | None = None; parser_name: str | None = None; error: str | None = None
        file_ast: list[dict[str, Any]] = []; file_calls: list[dict[str, Any]] = []; facts = {"arguments": [], "targets": [], "bindings": [], "references": []}
        if rel.casefold() == "_meta.json":
            status = "excluded_evaluation_metadata"
        elif path.is_symlink(): status = "symlink_rejected"; error = "SymlinkDetectedAfterInventory"
        elif not path.is_file() or dataset_root not in path.resolve().parents: status = "path_rejected"; error = "PathIsolationFailure"
        elif path.stat().st_size > max_source_bytes: status = "source_size_limit"
        elif _sha256(path) != sha: status = "hash_mismatch"; error = "InventoryHashMismatch"
        else:
            data = path.read_bytes(); selection = registry.select(str(row["extension"]), data[:512])
            if selection is not None:
                language = selection.parser.language_id; parser_name = selection.parser.parser_name
                parsed = selection.parser.parse(data, max_entities=10_000, max_depth=512, max_parse_millis=5_000)
                status = parsed.parse_status; error = parsed.error_type
                if parsed.is_structurally_available:
                    for ordinal, entity in enumerate(parsed.entities):
                        ast_id = _ast_id(case_id, rel, sha, parser_name, ordinal, entity)
                        evidence = f"file-sha256:{sha}:L{entity.span.line_start}-L{entity.span.line_end}"
                        file_ast.append({"ast_entity_id": ast_id, "case_id": case_id, "relative_path": rel,
                            "language_id": language, "native_kind": entity.native_kind,
                            "normalized_kind": entity.normalized_kind.value, "line_start": entity.span.line_start,
                            "line_end": entity.span.line_end, "column_start": entity.span.column_start,
                            "column_end": entity.span.column_end, "evidence_ref": evidence})
                        call = callsite_row(case_id=case_id, relative_path=rel, ast_entity_id=ast_id,
                                           language_id=language, entity=entity, evidence_ref=evidence)
                        if call is not None: file_calls.append(call)
                    if mode == "extended":
                        try:
                            call_by_ast = {str(item["ast_entity_id"]): str(item["callsite_id"]) for item in file_calls}
                            structural_lookup = {
                                (item["native_kind"], item["line_start"], item["line_end"],
                                 item["column_start"], item["column_end"]):
                                (str(item["ast_entity_id"]), call_by_ast.get(str(item["ast_entity_id"])))
                                for item in file_ast
                            }
                            facts = extract_security_structure(data=data, case_id=case_id, relative_path=rel,
                                                               language_id=language, file_sha256=sha,
                                                               structural_lookup=structural_lookup)
                            # Fine-grained extension nodes (arguments, parameters, config keys) are
                            # explicit AST entities so every fact has a locally validated parent FK.
                            known_ast = {item["ast_entity_id"] for item in file_ast}
                            for fact in [*facts["arguments"], *facts["targets"], *facts["bindings"], *facts["references"]]:
                                ast_id = fact.get("ast_entity_id")
                                if not ast_id or ast_id in known_ast:
                                    continue
                                known_ast.add(ast_id)
                                file_ast.append({"ast_entity_id": ast_id, "case_id": case_id, "relative_path": rel,
                                    "language_id": language, "native_kind": "security_structure_evidence",
                                    "normalized_kind": "OTHER", "line_start": fact["line_start"],
                                    "line_end": fact["line_end"], "column_start": fact["column_start"],
                                    "column_end": fact["column_end"], "evidence_ref": fact["evidence_ref"]})
                        except (UnicodeDecodeError, SyntaxError, ValueError, MemoryError, RecursionError) as exc:
                            status = "partial"; error = f"SecurityStructure{type(exc).__name__}"
        ast_rows.extend(file_ast); calls.extend(file_calls); arguments.extend(facts["arguments"]); targets.extend(facts["targets"]); bindings.extend(facts["bindings"]); references.extend(facts["references"])
        coverage.append({"case_id": case_id, "relative_path": rel, "file_sha256": sha,
            "language_id": language, "parser_name": parser_name, "parse_status": status,
            "entity_count": len(file_ast), "callsite_count": len(file_calls),
            "argument_fact_count": len(facts["arguments"]), "target_fact_count": len(facts["targets"]),
            "binding_fact_count": len(facts["bindings"]), "reference_fact_count": len(facts["references"]), "error_type": error})
    for values, key in ((ast_rows, "ast_entity_id"), (calls, "callsite_id"), (arguments, "argument_fact_id"),
                        (targets, "target_fact_id"), (bindings, "binding_fact_id"), (references, "reference_fact_id")):
        values.sort(key=lambda row: (row["case_id"], row["relative_path"], row.get("line_start", 0), row[key]))
    _table(output / "ast_entities.parquet", ast_rows, RSA_AST_ENTITY_SCHEMA); _table(output / "callsites.parquet", calls, CALLSITE_SCHEMA)
    _table(output / "argument_facts.parquet", arguments, ARGUMENT_FACT_SCHEMA); _table(output / "target_facts.parquet", targets, TARGET_FACT_SCHEMA)
    _table(output / "binding_facts.parquet", bindings, BINDING_FACT_SCHEMA); _table(output / "reference_facts.parquet", references, REFERENCE_FACT_SCHEMA)
    _table(output / "file_coverage.parquet", coverage, RSA_FILE_COVERAGE_SCHEMA)
    by_language: dict[str, Counter[str]] = defaultdict(Counter)
    for row in coverage:
        lang = str(row["language_id"] or "unsupported"); by_language[lang]["files"] += 1; by_language[lang]["callsites"] += int(row["callsite_count"]); by_language[lang]["arguments"] += int(row["argument_fact_count"]); by_language[lang]["targets"] += int(row["target_fact_count"])
    call_coverage = [{"language_id": key, **dict(value)} for key, value in sorted(by_language.items())]
    _csv(output / "callsite_coverage.csv", call_coverage, ["language_id", "files", "callsites", "arguments", "targets"])
    per_skill: dict[str, Counter[str]] = defaultdict(Counter)
    for row in coverage:
        bucket = per_skill[str(row["case_id"])]
        bucket["files"] += 1; bucket["ast_entities"] += int(row["entity_count"]); bucket["callsites"] += int(row["callsite_count"])
        bucket["arguments"] += int(row["argument_fact_count"]); bucket["targets"] += int(row["target_fact_count"])
        bucket["bindings"] += int(row["binding_fact_count"]); bucket["references"] += int(row["reference_fact_count"])
    skill_rows = [{"case_id": key, **dict(value)} for key, value in sorted(per_skill.items())]
    _csv(output / "skill_coverage.csv", skill_rows, ["case_id", "files", "ast_entities", "callsites", "arguments", "targets", "bindings", "references"])
    resolution_counts = Counter(str(row["resolution_status"]) for row in bindings)
    _csv(output / "binding_resolution_distribution.csv",
         [{"resolution_status": key, "count": value} for key, value in sorted(resolution_counts.items())],
         ["resolution_status", "count"])
    unresolved_counts = Counter(str(row["parse_status"]) for row in coverage if row["parse_status"] not in {"parsed"})
    _csv(output / "unsupported_unresolved_distribution.csv",
         [{"status": key, "file_count": value} for key, value in sorted(unresolved_counts.items())],
         ["status", "file_count"])
    _csv(output / "annotation_template.csv", [],
         ["case_id", "relative_path", "fact_type", "fact_id", "evidence_ref", "reviewer_verdict", "reviewer_notes"])
    limitations = [{"limitation": "STATIC_SYNTAX_ONLY", "affected_scope": "all", "interpretation": "facts do not establish execution, reachability, data access, transfer, intent, or risk"},
                   {"limitation": "NO_SYMBOLIC_EXECUTION", "affected_scope": "dynamic expressions", "interpretation": "dynamic values remain unresolved"},
                   {"limitation": "CONFIG_SPAN_FALLBACK", "affected_scope": "unusual JSON/TOML key encodings", "interpretation": "hierarchy is parser-derived; a key that cannot be located exactly retains an explicit file-level span"}]
    _csv(output / "extraction_limitations.csv", limitations, ["limitation", "affected_scope", "interpretation"])
    manifest = {"schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION, "mode": mode,
        "created_at_utc": datetime.now(timezone.utc).isoformat(), "inventory_manifest_sha256": _sha256(Path(inventory_dir) / "inventory_manifest.json"),
        "dataset_tree_sha256": inv_manifest["dataset_tree_sha256"], "selected_case_count": len(selected),
        "label_fields_used_for_extraction": False, "evaluation_metadata_excluded_from_features": True,
        "runtime_seconds": time.perf_counter() - started, "peak_memory_bytes": None,
        "environment": {"python": platform.python_version(), "os": platform.platform()}, "counts": {
            "files": len(coverage), "ast_entities": len(ast_rows), "callsites": len(calls), "arguments": len(arguments),
            "targets": len(targets), "bindings": len(bindings), "references": len(references)}}
    names = ("ast_entities.parquet", "callsites.parquet", "argument_facts.parquet", "target_facts.parquet",
             "binding_facts.parquet", "reference_facts.parquet", "file_coverage.parquet", "callsite_coverage.csv",
             "skill_coverage.csv", "binding_resolution_distribution.csv", "unsupported_unresolved_distribution.csv",
             "annotation_template.csv", "extraction_limitations.csv")
    manifest["outputs"] = {name: _sha256(output / name) for name in names}; _json(output / "manifest.json", manifest)
    validation = validate_mg1_rsa(output, inventory_dir); _json(output / "validation.json", validation)
    return manifest


def _assert_schema(path: Path, schema: pa.Schema) -> list[dict[str, Any]]:
    actual = pq.ParquetFile(path).schema_arrow
    if not actual.equals(schema, check_metadata=False): raise ValueError(f"schema mismatch: {path.name}")
    return pq.read_table(path).to_pylist()


def validate_mg1_rsa(run_dir: Path, inventory_dir: Path) -> dict[str, Any]:
    run = run_dir.expanduser().resolve(); _, inventory, _, inv_manifest = _load_inventory(inventory_dir)
    manifest = json.loads((run / "manifest.json").read_text(encoding="utf-8"))
    schema_version = str(manifest.get("schema_version"))
    if schema_version not in SUPPORTED_SCHEMA_VERSIONS: raise ValueError("unsupported MG1 RSA schema")
    if manifest.get("dataset_tree_sha256") != inv_manifest.get("dataset_tree_sha256"): raise ValueError("inventory provenance mismatch")
    for name, expected in manifest.get("outputs", {}).items():
        if _sha256(run / name) != expected: raise ValueError(f"output artifact hash mismatch: {name}")
    ast_rows = _assert_schema(run / "ast_entities.parquet", RSA_AST_ENTITY_SCHEMA); calls = _assert_schema(run / "callsites.parquet", CALLSITE_SCHEMA)
    argument_schema = ARGUMENT_FACT_SCHEMA_V1 if schema_version == SCHEMA_VERSION_V1 else ARGUMENT_FACT_SCHEMA
    facts = [(_assert_schema(run / "argument_facts.parquet", argument_schema), "argument_fact_id"),
             (_assert_schema(run / "target_facts.parquet", TARGET_FACT_SCHEMA), "target_fact_id"),
             (_assert_schema(run / "binding_facts.parquet", BINDING_FACT_SCHEMA), "binding_fact_id"),
             (_assert_schema(run / "reference_facts.parquet", REFERENCE_FACT_SCHEMA), "reference_fact_id")]
    coverage = _assert_schema(run / "file_coverage.parquet", RSA_FILE_COVERAGE_SCHEMA)
    inventory_keys = {(str(row["case_id"]), str(row["relative_path"])): str(row["file_sha256"]) for row in inventory}
    ast_ids = {str(row["ast_entity_id"]) for row in ast_rows}; call_ids = {str(row["callsite_id"]) for row in calls}
    if len(ast_ids) != len(ast_rows) or len(call_ids) != len(calls): raise ValueError("duplicate AST or callsite IDs")
    if any(len(value) != 64 or any(character not in "0123456789abcdef" for character in value) for value in [*ast_ids, *call_ids]):
        raise ValueError("non-deterministic ID format")
    errors: list[str] = []
    for rows, id_key in facts:
        ids = [str(row[id_key]) for row in rows]
        if len(ids) != len(set(ids)): errors.append(f"duplicate {id_key}")
        if any(len(value) != 64 or any(character not in "0123456789abcdef" for character in value) for value in ids): errors.append(f"invalid deterministic ID: {id_key}")
        for row in rows:
            key = (str(row["case_id"]), str(row["relative_path"]))
            if key not in inventory_keys: errors.append(f"case/file isolation failure: {id_key}")
            if int(row["line_start"]) < 1 or int(row["line_end"]) < int(row["line_start"]): errors.append(f"invalid span: {id_key}")
            if row.get("ast_entity_id") not in ast_ids:
                errors.append(f"AST parent foreign key failure: {id_key}")
            if row.get("callsite_id") is not None and row.get("callsite_id") not in call_ids:
                errors.append(f"callsite foreign key failure: {id_key}")
            if row["resolution_status"] not in {"RESOLVED_LITERAL", "RESOLVED_BINDING", "PARTIAL", "UNRESOLVED", "NOT_APPLICABLE"}: errors.append(f"invalid resolution: {id_key}")
            if row["schema_version"] != schema_version: errors.append(f"row schema version mismatch: {id_key}")
            if schema_version == SCHEMA_VERSION and id_key == "argument_fact_id":
                loc = Location(int(row["line_start"]), int(row["line_end"]), row["column_start"], row["column_end"])
                expected = argument_fact_id_v2(case_id=str(row["case_id"]), relative_path=str(row["relative_path"]),
                    callsite_id=str(row["callsite_id"]), occurrence=str(row["syntactic_occurrence"]), loc=loc)
                if row[id_key] != expected: errors.append("argument deterministic identity mismatch")
            if schema_version == SCHEMA_VERSION and id_key == "binding_fact_id":
                expected = binding_fact_id_v2(case_id=str(row["case_id"]), relative_path=str(row["relative_path"]),
                    entity_id=str(row["ast_entity_id"]), name=str(row["binding_name"]), kind=str(row["binding_kind"]),
                    origin=str(row["origin"]), shadowed=bool(row["shadowed"]), imported_from=row["imported_from"])
                if row[id_key] != expected: errors.append("binding deterministic identity mismatch")
    for row in [*ast_rows, *calls]:
        if (str(row["case_id"]), str(row["relative_path"])) not in inventory_keys: errors.append("baseline foreign key failure")
    coverage_keys = {(str(row["case_id"]), str(row["relative_path"])) for row in coverage}
    if not coverage_keys <= set(inventory_keys): errors.append("coverage foreign key failure")
    for row in coverage:
        if inventory_keys.get((str(row["case_id"]), str(row["relative_path"]))) != str(row["file_sha256"]):
            errors.append("coverage file hash mismatch")
    if errors: raise ValueError("; ".join(sorted(set(errors))))
    return {"status": "valid", "schema_version": schema_version, "validated_at_utc": datetime.now(timezone.utc).isoformat(),
            "file_count": len(coverage), "ast_entity_count": len(ast_rows), "callsite_count": len(calls),
            "fact_count": sum(len(rows) for rows, _ in facts), "duplicate_count": 0, "invalid_span_count": 0,
            "case_isolation_errors": 0, "foreign_key_errors": 0, "output_provenance": "verified"}


def compare_mg1_rsa(baseline_dir: Path, extended_dir: Path, output_dir: Path) -> dict[str, Any]:
    baseline = baseline_dir.expanduser().resolve(); extended = extended_dir.expanduser().resolve()
    for run in (baseline, extended):
        validation_path = run / "validation.json"
        if not validation_path.is_file() or json.loads(validation_path.read_text(encoding="utf-8")).get("status") != "valid":
            raise ValueError(f"comparison requires a validated run: {run}")
    base_manifest = json.loads((baseline / "manifest.json").read_text(encoding="utf-8")); ext_manifest = json.loads((extended / "manifest.json").read_text(encoding="utf-8"))
    if base_manifest.get("mode") != "baseline" or ext_manifest.get("mode") != "extended": raise ValueError("compare requires baseline then extended runs")
    if base_manifest.get("dataset_tree_sha256") != ext_manifest.get("dataset_tree_sha256"): raise ValueError("runs use different RSA inventories")
    output = _new_output(output_dir, baseline, extended)
    keys = ["files", "ast_entities", "callsites", "arguments", "targets", "bindings", "references"]
    rows = [{"metric": key, "baseline": int(base_manifest["counts"].get(key, 0)), "extended": int(ext_manifest["counts"].get(key, 0)),
             "difference": int(ext_manifest["counts"].get(key, 0)) - int(base_manifest["counts"].get(key, 0))} for key in keys]
    _csv(output / "baseline_extended_comparison.csv", rows, ["metric", "baseline", "extended", "difference"])
    report = {"schema_version": "mg1_rsa_comparison_v1", "status": "descriptive_only", "dataset_tree_sha256": base_manifest["dataset_tree_sha256"],
              "comparison": rows, "interpretation": "Differences measure extraction coverage, not maliciousness accuracy or AST correctness."}
    _json(output / "comparison.json", report); return report
