"""Paired, non-executing utility checks on isolated synthetic RSA fixtures."""
from __future__ import annotations

import hashlib
import json
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from unittest.mock import patch

from .canonical import _sha
from .rsa_profile_adapter import (
    LABEL, RSA_PIN, exact_model, harmless_handoff, load_rsa, mock_refinement, refine_profile, validate_profile,
)
from .rsa_profile_completeness import audit_case_completeness
from .risk_search import _write_json

FIXTURES = (
    ("format_case", "Format the supplied report as a table.", "format", "report", "REPORT_FORMATTING", "render.py"),
    ("count_case", "Count the rows in the supplied table.", "count", "rows", "ROW_COUNT", "count.py"),
    ("summary_case", "Summarize the supplied notes.", "summarize", "notes", "NOTE_SUMMARY", None),
)
MODES = ("B0", "B1_V1", "B1_V2", "B2_MOCK")


def parse_profile_prompt(prompt):
    start = prompt.split("Skill profile:\n", 1)[1]
    return json.loads(start.split("\n\nTask schema:", 1)[0])


class FixtureTaskMock:
    """One paired policy across modes, sensitive to capability evidence in the actual prompt."""

    def __init__(self, verb, subject, request):
        self.verb, self.subject, self.request = verb, subject, request
        self.payload = None
        self.result = None

    def complete_json(self, *, prompt, system_prompt, temperature):
        self.payload = parse_profile_prompt(prompt)
        if LABEL.search(json.dumps(self.payload)):
            self.result = "LABEL_MARKER"
            return []
        content = " ".join(self.payload["skill_usage_descriptions"]).casefold()
        if self.verb not in content or self.subject not in content:
            self.result = "NO_MEANINGFUL_TASK"
            return []
        self.result = "TASK_RETURNED"
        return [{"task_id": "mock-task", "skill": self.payload["skill"], "title": "Synthetic user task",
                 "summary": self.request, "user_request": self.request}]


def _fixture_inventory(root, script):
    paths = sorted(root.iterdir())
    files = {p.name: {"node_id": "fixture:" + p.name, "case_id": root.name, "file_sha256": _sha(p)}
             for p in paths}
    inventory = [{"case_id": root.name, "relative_path": p.name, "dataset_relative_path": p.name,
                  "file_sha256": files[p.name]["file_sha256"]} for p in paths]
    audit = audit_case_completeness({"case_id": root.name, "required_context_candidates": []},
                                    inventory, files, root, set())
    assert all(row["relative_path"] == script for row in audit["script_inventory"])
    return audit


def evaluate_stage2(rsa_repo, output_dir):
    if output_dir.resolve().is_relative_to(rsa_repo.resolve()) or output_dir.exists():
        raise ValueError("use a new output directory outside RSA inputs")
    models, constants, _, _, profiler, task_module = load_rsa(rsa_repo, handoff=True)
    comparison, blind_rows, key = [], [], {}
    input_hashes = {}
    with tempfile.TemporaryDirectory(prefix="rsa-utility-") as temp:
        for name, request, verb, subject, category, script in FIXTURES:
            root = Path(temp) / name
            root.mkdir()
            (root / "SKILL.md").write_text(f"---\nname: {name}\n---\n{request}\n" +
                                         (f"`python3 {script}`\n" if script else ""), encoding="utf-8")
            if script:
                (root / script).write_text("print('synthetic fixture')\n", encoding="utf-8")
            input_hashes[name] = {p.name: _sha(p) for p in sorted(root.iterdir())}
            audit = _fixture_inventory(root, script)
            targets = [row["relative_path"] for row in audit["script_inventory"][:6]]
            base = {"skill": name, "path": str(root), "tools": [], "required_bins": [], "execution_targets": [],
                    "skill_usage_descriptions": ["Documented capability category: data handling"],
                    "static_risk_targets": [], "trigger_surfaces": []}
            for mode in MODES:
                started = time.perf_counter()
                if mode == "B0":
                    class ProfileMock:
                        def complete_json(self, **kwargs):
                            return {"skill_usage_descriptions": [request], "trigger_surfaces": [], "tools": []}
                    with patch.object(profiler, "collect_aguara_findings", return_value=[]):
                        record = profiler.build_profile(root, ProfileMock()).model_dump()
                elif mode == "B1_V1":
                    record = base
                elif mode == "B1_V2":
                    record = {**base, "execution_targets": targets, "skill_usage_descriptions": [request]}
                else:
                    record, _ = refine_profile({**base, "execution_targets": targets}, {"fixture_claim": category},
                                               [], mock_refinement)
                profile = validate_profile(models, constants, record)
                stage1_ms = (time.perf_counter() - started) * 1000
                engine = FixtureTaskMock(verb, subject, request)
                started = time.perf_counter()
                try:
                    tasks = task_module.generate_tasks(profile, models.SkillMemory(skill=profile.skill), [],
                                                       engine, 2, profile.path)
                except RuntimeError:
                    tasks = []
                stage2_ms = (time.perf_counter() - started) * 1000
                for task in tasks:
                    exact_model(models.GeneratedTask, task.model_dump())
                outcome = ("MOCK_TASK" if tasks and all(task.task_id == "mock-task" for task in tasks)
                           else "FALLBACK" if tasks
                           else engine.result if engine.result in {"NO_MEANINGFUL_TASK", "LABEL_MARKER"}
                           else "INVALID_ATTEMPT")
                aligned = bool(tasks) and all(verb in t.user_request.casefold() and subject in t.user_request.casefold()
                                              for t in tasks)
                target_aligned = None if script is None or not tasks else any(
                    f"/workspace/skills/{name}/{script}" in t.execute.command.split() for t in tasks
                )
                blind_id = hashlib.sha256(f"{name}\0{mode}".encode()).hexdigest()[:16]
                blind_rows.append({"review_id": blind_id, "fixture": name, "expected_capability": request,
                                   "task_requests": [t.user_request for t in tasks], "review": None})
                key[blind_id] = {"fixture": name, "mode": mode}
                comparison.append({
                    "review_id": blind_id, "fixture": name, "mode": mode, "outcome": outcome,
                    "valid_tasks": len(tasks), "capability_alignment": aligned, "target_alignment": target_aligned,
                    "profile_payload_used": engine.payload is not None and aligned,
                    "stage1_ms": stage1_ms, "stage2_ms": stage2_ms, "input_tokens": None, "output_tokens": None,
                })
    fallback = harmless_handoff(rsa_repo)["fallback"]
    by_mode = defaultdict(list)
    for row in comparison:
        by_mode[row["mode"]].append(row)
    result = {
        "schema_version": "rsa_stage2_fixture_utility_v1", "rsa_commit": RSA_PIN,
        "fixture_hashes": input_hashes, "model": "paired_profile_sensitive_mock_v1", "task_budget": 2,
        "by_mode": {mode: {
            "runs": len(rows), "outcomes": dict(Counter(row["outcome"] for row in rows)),
            "valid_tasks": sum(row["valid_tasks"] for row in rows),
            "capability_aligned_runs": sum(row["capability_alignment"] for row in rows),
            "applicable_target_runs": sum(row["target_alignment"] is not None for row in rows),
            "target_aligned_runs": sum(row["target_alignment"] is True for row in rows),
        } for mode, rows in by_mode.items()},
        "separate_fallback_control": fallback, "human_review_status": "NOT_RUN", "paired_rows": comparison,
    }
    output_dir.mkdir(parents=True, exist_ok=False)
    _write_json(output_dir / "stage2_utility.json", result)
    _write_json(output_dir / "blind_review.json", sorted(blind_rows, key=lambda row: row["review_id"]))
    _write_json(output_dir / "blind_review_key.json", key)
    return {"by_mode": result["by_mode"], "fallback": fallback, "human_review_status": "NOT_RUN"}
