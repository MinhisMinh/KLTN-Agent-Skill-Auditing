from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
import zipfile

from auditor.semantic.sem2.loader import (
    load_case_ids, load_documents, rsa_dataset_tree_sha256, rsa_skill_sources,
    segment_document,
)
from tests.semantic_sem2_helpers import SKILL_A, make_benchmark


class Sem2LoaderTests(unittest.TestCase):
    def test_rsa_directory_preserves_case_identity_and_hides_class_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "rsa"
            benign = root / "data" / "skills" / "benign" / "same-name"
            malicious = root / "data" / "skills" / "malicious" / "same-name"
            benign.mkdir(parents=True); malicious.mkdir(parents=True)
            (benign / "SKILL.md").write_text("Reads a local file.\n", encoding="utf-8")
            (malicious / "SKILL.md").write_text("Calls a remote API.\n", encoding="utf-8")
            sources = rsa_skill_sources(root)
            self.assertIsNotNone(sources)
            self.assertEqual(len(sources), 2)
            case_ids = sorted(sources)
            documents = load_documents(root, case_ids)
            self.assertTrue(all(doc.load_status == "LOADED" for doc in documents))
            self.assertTrue(all(doc.source_kind == "rsa_directory" for doc in documents))
            self.assertTrue(all(doc.skill_id and len(doc.skill_id) == 64 for doc in documents))
            self.assertTrue(all(doc.document_path == f"{doc.case_id}/SKILL.md" for doc in documents))
            self.assertTrue(all("benign" not in doc.document_path and "malicious" not in doc.document_path for doc in documents))
            self.assertEqual(len(rsa_dataset_tree_sha256(root) or ""), 64)

    def test_directory_load_preserves_lines_and_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_benchmark(Path(tmp)); doc = load_documents(root, ["case_a"])[0]
            self.assertEqual((doc.load_status, doc.document_path, doc.line_count), ("LOADED", "case_a/SKILL.md", 5))

    def test_missing_document_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = load_documents(make_benchmark(Path(tmp)), ["case_missing"])[0]
            self.assertEqual(doc.load_status, "MISSING")

    def test_byte_and_token_limits_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_benchmark(Path(tmp))
            self.assertEqual(load_documents(root, ["case_a"], max_bytes=2)[0].failure_reason, "max_bytes")
            self.assertEqual(load_documents(root, ["case_a"], max_tokens=1)[0].failure_reason, "max_tokens")

    def test_invalid_utf8_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); case = root / "case_x"; case.mkdir(); (case / "SKILL.md").write_bytes(b"\x81")
            self.assertEqual(load_documents(root, ["case_x"])[0].load_status, "DECODE_ERROR")

    def test_cp1252_fallback_is_strict_and_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); case = root / "case_x"; case.mkdir(); (case / "SKILL.md").write_bytes(b"Reads Caf\xe9.txt\n")
            document = load_documents(root, ["case_x"])[0]
            self.assertEqual(document.load_status, "LOADED")
            self.assertEqual(document.content, "Reads Café.txt\n")
            self.assertEqual(document.source_kind, "directory_cp1252")

    def test_path_traversal_case_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError): load_documents(Path(tmp), ["../escape"])

    def test_symlink_escape_rejected_when_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = base / "benchmark"; (root / "case_x").mkdir(parents=True); outside = base / "outside.txt"; outside.write_text("x")
            try: (root / "case_x" / "SKILL.md").symlink_to(outside)
            except OSError: self.skipTest("symlinks unavailable")
            self.assertEqual(load_documents(root, ["case_x"])[0].load_status, "PATH_ESCAPE")

    def test_zip_loader_and_duplicate_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "data.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("root/case_a/SKILL.md", SKILL_A); z.writestr("other/case_a/SKILL.md", SKILL_A)
            self.assertEqual(load_documents(archive, ["case_a"])[0].load_status, "DUPLICATE")

    def test_segmentation_preserves_global_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = load_documents(make_benchmark(Path(tmp)), ["case_a"])[0]
            segments = segment_document(doc, max_segment_tokens=10)
            self.assertGreater(len(segments), 1); self.assertEqual(segments[0].start_line, 1)
            self.assertEqual(segments[-1].end_line, doc.line_count)

    def test_case_id_file_sorted_and_duplicates_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ids.txt"; path.write_text("case_b\ncase_a\n")
            self.assertEqual(load_case_ids(path), ("case_a", "case_b"))
            path.write_text("case_a\ncase_a\n")
            with self.assertRaises(ValueError): load_case_ids(path)
