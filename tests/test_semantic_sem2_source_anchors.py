from __future__ import annotations

import json
import unittest

from auditor.semantic.sem2.claim_extractor import ClaimValidationError, validate_claim_payload
from auditor.semantic.sem2.loader import Document, segment_document


def _document(text: str) -> Document:
    return Document(
        "case_anchor", None, "case_anchor/SKILL.md", "directory", "LOADED", text,
        "a" * 64, len(text.encode()), len(text), len(text.splitlines()), 20, None,
    )


def _claim(**changes):
    value = {
        "claim_category": "FILE_ACCESS", "normalized_action": "read file",
        "normalized_target": None, "subject_or_actor": None,
        "modality": "ASSERTED", "polarity": "AFFIRMED",
        "source_line_start": 1, "source_line_end": 1,
        "uncertainty_reason": None,
    }
    value.update(changes)
    return value


def _validate(text: str, claim: dict):
    document = _document(text); segment = segment_document(document)[0]
    return validate_claim_payload(
        json.dumps({"claims": [claim]}), document, segment,
        model_id="fixture/model", method="fixture_anchor",
    )[0]


class Sem2SourceAnchorTests(unittest.TestCase):
    def test_markdown_formatting_is_recovered_exactly(self):
        text = "# Capability\n- **Reads**  `./input.txt`  when requested.\n"
        row = _validate(text, _claim(source_line_start=2, source_line_end=2))
        self.assertEqual(row["claim_text"], "- **Reads**  `./input.txt`  when requested.")

    def test_multiline_excerpt_preserves_negation_condition_and_uncertainty(self):
        text = "If configured:\n  - never send records\n  - unless an operator approves\n"
        row = _validate(text, _claim(
            claim_category="NETWORK_ACCESS", normalized_action="send records",
            modality="CONDITIONAL", polarity="NEGATED",
            source_line_start=1, source_line_end=3,
            uncertainty_reason="operator approval condition",
        ))
        self.assertEqual(row["claim_text"], text.rstrip("\n"))
        self.assertEqual((row["modality"], row["polarity"]), ("CONDITIONAL", "NEGATED"))
        self.assertEqual(row["uncertainty_reason"], "operator approval condition")

    def test_tabs_indentation_and_repeated_whitespace_are_not_normalized(self):
        source = "\tReads   ./input.txt  exactly."
        row = _validate(source + "\n", _claim())
        self.assertEqual(row["claim_text"], source)

    def test_synthetic_line_prefix_is_not_part_of_recovered_text(self):
        text = "Never execute shell commands.\n"
        document = _document(text); segment = segment_document(document)[0]
        self.assertEqual(segment.numbered_text, "L000001: Never execute shell commands.")
        row = validate_claim_payload(
            json.dumps({"claims": [_claim(
                claim_category="PROCESS_EXECUTION", normalized_action="execute shell command",
                modality="NEGATED", polarity="NEGATED",
            )]}), document, segment, model_id="fixture/model", method="fixture_anchor",
        )[0]
        self.assertEqual(row["claim_text"], "Never execute shell commands.")

    def test_model_paraphrase_or_fabricated_cross_line_text_is_rejected(self):
        claim = _claim(claim_text="Paraphrased content not present in source")
        document = _document("Reads ./input.txt.\n"); segment = segment_document(document)[0]
        with self.assertRaises(ClaimValidationError) as caught:
            validate_claim_payload(json.dumps({"claims": [claim]}), document, segment, model_id="fixture", method="fixture")
        self.assertEqual(caught.exception.code, "INVALID_CLAIM_FIELDS")

    def test_one_invalid_claim_rejects_the_entire_response(self):
        document = _document("Reads ./input.txt.\nNever execute commands.\n")
        segment = segment_document(document)[0]
        valid = _claim(source_line_start=1, source_line_end=1)
        invalid = _claim(source_line_start=2, source_line_end=2, claim_text="fabricated")
        with self.assertRaises(ClaimValidationError) as caught:
            validate_claim_payload(
                json.dumps({"claims": [valid, invalid]}), document, segment,
                model_id="fixture", method="fixture",
            )
        self.assertEqual(caught.exception.code, "INVALID_CLAIM_FIELDS")

    def test_reversed_out_of_segment_and_blank_citations_are_rejected(self):
        document = _document("Reads ./input.txt.\n\nNever execute commands.\n")
        segment = segment_document(document)[0]
        for claim in (
            _claim(source_line_start=3, source_line_end=2),
            _claim(source_line_start=4, source_line_end=4),
            _claim(source_line_start=2, source_line_end=2),
        ):
            with self.subTest(claim=claim), self.assertRaises(ClaimValidationError) as caught:
                validate_claim_payload(json.dumps({"claims": [claim]}), document, segment, model_id="fixture", method="fixture")
            self.assertEqual(caught.exception.code, "INVALID_SOURCE_SPAN")


if __name__ == "__main__":
    unittest.main()
