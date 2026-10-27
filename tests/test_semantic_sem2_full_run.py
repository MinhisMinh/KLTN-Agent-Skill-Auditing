from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from auditor.semantic.config import load_config
from auditor.semantic.llm_client import ClientFailure
from auditor.semantic.sem2.claim_extractor import MockClaimClient
from auditor.semantic.sem2.full_run import (
    merge_sem2_claims, plan_sem2_batches, run_sem2_batch, validate_batch_plan,
)
from auditor.semantic.sem2.validation import validate_sem2_run
from auditor.semantic.sem2.workflow import run_sem2
from tests.semantic_sem2_helpers import make_benchmark


MODEL = "Qwen/Qwen2.5-Coder-14B-Instruct-AWQ"


class InterruptingClient(MockClaimClient):
    def __init__(self, config, interrupt_at: int):
        super().__init__(config); self.interrupt_at = interrupt_at

    def invoke(self, messages, **kwargs):
        if self.invoke_count + 1 == self.interrupt_at:
            self.invoke_count += 1
            raise KeyboardInterrupt("simulated Kaggle disconnect")
        return super().invoke(messages, **kwargs)


class FailingCallClient(MockClaimClient):
    def __init__(self, config, fail_at: int):
        super().__init__(config); self.fail_at = fail_at

    def invoke(self, messages, **kwargs):
        if self.invoke_count + 1 == self.fail_at:
            self.invoke_count += 1
            raise ClientFailure("unreachable", "simulated disconnect", True, 1)
        return super().invoke(messages, **kwargs)


class Sem2FullRunTests(unittest.TestCase):
    def setUp(self):
        self.config = load_config({
            "KAGGLE_LLM_MODEL": MODEL,
            "SEMANTIC_LLM_MAX_TOKENS": "64",
            "SEMANTIC_LLM_TEMPERATURE": "0",
        }, mock=True)

    def _long_benchmark(self, root: Path) -> tuple[Path, int]:
        benchmark = make_benchmark(root)
        text = "\n".join(f"Reads file ./input_{index}.txt." for index in range(8)) + "\n"
        (benchmark / "case_a" / "SKILL.md").write_text(text, encoding="utf-8")
        return benchmark, 8

    def _plan(self, root: Path, *, batch_size: int = 1) -> tuple[Path, Path]:
        benchmark = make_benchmark(root)
        ids = root / "ids.txt"; ids.write_text("case_a\ncase_b\n", encoding="utf-8")
        plan = root / "plan"
        result = plan_sem2_batches(
            benchmark_root=benchmark, case_ids_file=ids, batch_size=batch_size,
            plan_dir=plan, model_id=MODEL, mode="mock", max_tokens=64,
            max_segment_tokens=32,
        )
        self.assertEqual(result["status"], "valid")
        return benchmark, plan

    def test_successful_segment_cache_reuse_has_zero_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark, _ = self._long_benchmark(root)
            checkpoint = root / "checkpoint.sqlite"; run_id = "stable-workflow"
            first = MockClaimClient(self.config)
            run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "one",
                     config=self.config, mode="claims_only", client=first,
                     checkpoint_path=checkpoint, run_id=run_id, max_segment_tokens=12)
            second = MockClaimClient(self.config)
            result = run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "two",
                              config=self.config, mode="claims_only", client=second,
                              checkpoint_path=checkpoint, run_id=run_id, max_segment_tokens=12)
            self.assertGreater(first.invoke_count, 1)
            self.assertEqual(second.invoke_count, 0)
            self.assertEqual(result["progress"]["new_llm_calls"], 0)

    def test_document_model_and_inference_changes_invalidate_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark = make_benchmark(root); checkpoint = root / "checkpoint.sqlite"; run_id = "stable"
            run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "one", config=self.config,
                     mode="claims_only", checkpoint_path=checkpoint, run_id=run_id)
            (benchmark / "case_a" / "SKILL.md").write_text("Reads file ./changed.txt.\n", encoding="utf-8")
            changed_source = MockClaimClient(self.config)
            run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "two", config=self.config,
                     mode="claims_only", checkpoint_path=checkpoint, run_id=run_id, client=changed_source)
            self.assertGreater(changed_source.invoke_count, 0)
            model_config = load_config({"KAGGLE_LLM_MODEL": "fixture/other", "SEMANTIC_LLM_MAX_TOKENS": "64"}, mock=True)
            changed_model = MockClaimClient(model_config)
            run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "three", config=model_config,
                     mode="claims_only", checkpoint_path=checkpoint, run_id=run_id, client=changed_model)
            self.assertGreater(changed_model.invoke_count, 0)
            parameter_config = load_config({"KAGGLE_LLM_MODEL": MODEL, "SEMANTIC_LLM_MAX_TOKENS": "65"}, mock=True)
            changed_parameter = MockClaimClient(parameter_config)
            run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "four", config=parameter_config,
                     mode="claims_only", checkpoint_path=checkpoint, run_id=run_id, client=changed_parameter)
            self.assertGreater(changed_parameter.invoke_count, 0)

    def test_prompt_content_and_schema_changes_invalidate_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark = make_benchmark(root); checkpoint = root / "checkpoint.sqlite"; run_id = "identity"
            run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "one",
                     config=self.config, mode="claims_only", checkpoint_path=checkpoint, run_id=run_id)
            prompt_client = MockClaimClient(self.config)
            with patch("auditor.semantic.sem2.workflow.PROMPT_CONTENT_SHA256", "a" * 64):
                run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "prompt",
                         config=self.config, mode="claims_only", checkpoint_path=checkpoint,
                         run_id=run_id, client=prompt_client)
            self.assertGreater(prompt_client.invoke_count, 0)
            schema_client = MockClaimClient(self.config)
            with patch("auditor.semantic.sem2.workflow.CLAIM_SCHEMA_VERSION", "sem2_claims_test_change"):
                run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "schema",
                         config=self.config, mode="claims_only", checkpoint_path=checkpoint,
                         run_id=run_id, client=schema_client)
            self.assertGreater(schema_client.invoke_count, 0)
            decoding_client = MockClaimClient(self.config)
            with patch("auditor.semantic.sem2.workflow.structured_output_identity", return_value={"version": "changed"}):
                run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "decoding",
                         config=self.config, mode="claims_only", checkpoint_path=checkpoint,
                         run_id=run_id, client=decoding_client)
            self.assertGreater(decoding_client.invoke_count, 0)

    def test_interrupted_multisegment_resume_starts_at_incomplete_segment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark, _ = self._long_benchmark(root)
            checkpoint = root / "checkpoint.sqlite"; run_id = "interruptible"
            interrupted = InterruptingClient(self.config, interrupt_at=3)
            with self.assertRaises(KeyboardInterrupt):
                run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "interrupted",
                         config=self.config, mode="claims_only", client=interrupted,
                         checkpoint_path=checkpoint, run_id=run_id, max_segment_tokens=12)
            resumed = MockClaimClient(self.config)
            result = run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "resumed",
                              config=self.config, mode="claims_only", client=resumed,
                              checkpoint_path=checkpoint, run_id=run_id, max_segment_tokens=12,
                              resume=True, retry_failed=True)
            total = result["progress"]["completed_segments"]
            self.assertEqual(interrupted.invoke_count, 3)
            self.assertEqual(resumed.invoke_count, total - 2)
            self.assertEqual(result["status"], "COMPLETED")

    def test_failed_segment_is_not_reused_and_requires_retry_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark, _ = self._long_benchmark(root)
            checkpoint = root / "checkpoint.sqlite"; run_id = "retryable"
            failed = FailingCallClient(self.config, fail_at=2)
            first = run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "failed",
                             config=self.config, mode="claims_only", client=failed,
                             checkpoint_path=checkpoint, run_id=run_id, max_segment_tokens=12)
            self.assertEqual(first["status"], "FAILED")
            no_retry = MockClaimClient(self.config)
            second = run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "no_retry",
                              config=self.config, mode="claims_only", client=no_retry,
                              checkpoint_path=checkpoint, run_id=run_id, max_segment_tokens=12,
                              resume=True, retry_failed=False)
            self.assertEqual(no_retry.invoke_count, 0)
            self.assertEqual(second["status"], "FAILED")
            retry = MockClaimClient(self.config)
            third = run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "retry",
                             config=self.config, mode="claims_only", client=retry,
                             checkpoint_path=checkpoint, run_id=run_id, max_segment_tokens=12,
                             resume=True, retry_failed=True)
            self.assertEqual(retry.invoke_count, 1)
            self.assertEqual(third["status"], "COMPLETED")

    def test_plan_validation_rejects_duplicate_assignment_and_missing_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); _, plan = self._plan(root)
            manifest = json.loads((plan / "plan_manifest.json").read_text(encoding="utf-8"))
            second = plan / manifest["batches"][1]["case_ids_file"]
            second.write_text("case_a\n", encoding="utf-8")
            result = validate_batch_plan(plan)
            self.assertEqual(result["status"], "invalid")
            self.assertIn("duplicate_case_assignment", result["errors"])
            missing_ids = root / "missing.txt"; missing_ids.write_text("case_missing\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "missing SKILL.md"):
                plan_sem2_batches(benchmark_root=root / "benchmark", case_ids_file=missing_ids,
                                  batch_size=1, plan_dir=root / "bad", model_id=MODEL,
                                  mode="mock", max_tokens=64)

    def test_plan_rejects_prompt_and_schema_identity_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); _, plan = self._plan(root)
            path = plan / "plan_manifest.json"
            manifest = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema_version"], "sem2_batch_plan_v5")
            self.assertEqual(manifest["structured_output"]["transport_mode"], "guided_json_vllm")
            self.assertEqual(manifest["structured_output"]["parameter"], "guided_json")
            manifest["prompt"]["content_sha256"] = "0" * 64
            manifest["claim_schema_version"] = "different"
            manifest["structured_output"]["json_schema_sha256"] = "0" * 64
            path.write_text(json.dumps(manifest), encoding="utf-8")
            validation = validate_batch_plan(plan)
            self.assertEqual(validation["status"], "invalid")
            self.assertIn("plan_prompt_mismatch", validation["errors"])
            self.assertIn("plan_claim_schema_mismatch", validation["errors"])
            self.assertIn("plan_structured_output_mismatch", validation["errors"])

    def test_batch_repeat_is_validated_and_skips_all_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); _, plan = self._plan(root)
            first_client = MockClaimClient(self.config)
            first = run_sem2_batch(plan_dir=plan, batch_id="batch_0001", output_root=root / "batches",
                                   checkpoint_root=root / "checkpoints", config=self.config,
                                   client=first_client, resume=True, retry_failed=True)
            second_client = MockClaimClient(self.config)
            second = run_sem2_batch(plan_dir=plan, batch_id="batch_0001", output_root=root / "batches",
                                    checkpoint_root=root / "checkpoints", config=self.config,
                                    client=second_client, resume=True, retry_failed=True)
            self.assertEqual(first["status"], "COMPLETED")
            self.assertEqual(second["status"], "ALREADY_COMPLETED")
            self.assertEqual(second_client.invoke_count, 0)

    def test_max_cases_cannot_publish_false_complete_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); _, plan = self._plan(root, batch_size=2)
            result = run_sem2_batch(plan_dir=plan, batch_id="batch_0001", output_root=root / "batches",
                                    checkpoint_root=root / "checkpoints", config=self.config,
                                    max_cases=1, resume=True, retry_failed=True)
            self.assertEqual(result["status"], "PARTIAL")
            self.assertFalse((root / "batches" / "batch_0001").exists())
            self.assertIn("_partial", result["output_dir"])

    def test_complete_offline_merge_and_independent_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark, plan = self._plan(root); batches = root / "batches"
            for batch_id in ("batch_0001", "batch_0002"):
                run_sem2_batch(plan_dir=plan, batch_id=batch_id, output_root=batches,
                               checkpoint_root=root / "checkpoints", config=self.config,
                               resume=True, retry_failed=True)
            result = merge_sem2_claims(plan_dir=plan, batches_root=batches, output_dir=root / "merged")
            self.assertEqual(result["status"], "COMPLETED")
            self.assertEqual(result["merge"]["llm_requests"], 0)
            self.assertEqual(validate_sem2_run(root / "merged", benchmark_root=benchmark)["status"], "valid")

    def test_merge_rejects_missing_overlap_and_model_or_mode_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); _, plan = self._plan(root); batches = root / "batches"
            run_sem2_batch(plan_dir=plan, batch_id="batch_0001", output_root=batches,
                           checkpoint_root=root / "checkpoints", config=self.config,
                           resume=True, retry_failed=True)
            with self.assertRaisesRegex(ValueError, "incomplete merge"):
                merge_sem2_claims(plan_dir=plan, batches_root=batches, output_dir=root / "missing")
            run_sem2_batch(plan_dir=plan, batch_id="batch_0002", output_root=batches,
                           checkpoint_root=root / "checkpoints", config=self.config,
                           resume=True, retry_failed=True)
            manifest_path = batches / "batch_0002" / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["model"]["model_id"] = "fixture/other"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "model identity mismatch"):
                merge_sem2_claims(plan_dir=plan, batches_root=batches, output_dir=root / "model_mismatch")
            manifest["model"]["model_id"] = MODEL; manifest["model"]["mock"] = False
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "mock/live"):
                merge_sem2_claims(plan_dir=plan, batches_root=batches, output_dir=root / "mode_mismatch")

    def test_merge_rejects_overlapping_selection_and_extraction_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); _, plan = self._plan(root); batches = root / "batches"
            for batch_id in ("batch_0001", "batch_0002"):
                run_sem2_batch(plan_dir=plan, batch_id=batch_id, output_root=batches,
                               checkpoint_root=root / "checkpoints", config=self.config,
                               resume=True, retry_failed=True)
            path = batches / "batch_0002" / "manifest.json"
            manifest = json.loads(path.read_text(encoding="utf-8"))
            manifest["selection"]["case_ids"] = ["case_a"]
            path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid batch"):
                merge_sem2_claims(plan_dir=plan, batches_root=batches, output_dir=root / "overlap")
            manifest["selection"]["case_ids"] = ["case_b"]
            manifest["extraction_fingerprint"] = "0" * 64
            path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid batch"):
                merge_sem2_claims(plan_dir=plan, batches_root=batches, output_dir=root / "identity")

    def test_partial_failure_and_zero_claim_statuses_are_honest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark = make_benchmark(root)
            zero = run_sem2(benchmark_root=benchmark, case_ids=["case_b"], output_dir=root / "zero",
                            config=self.config, mode="claims_only")
            self.assertEqual(zero["status"], "COMPLETED")
            failing = MockClaimClient(self.config, invalid_output="not-json")
            partial = run_sem2(benchmark_root=benchmark, case_ids=["case_a", "case_b"],
                               output_dir=root / "partial", config=self.config,
                               mode="claims_only", client=failing)
            self.assertNotEqual(partial["status"], "COMPLETED")
            manifest = json.loads((root / "partial" / "manifest.json").read_text(encoding="utf-8"))
            self.assertNotEqual(manifest["completion_status"], "COMPLETED")

