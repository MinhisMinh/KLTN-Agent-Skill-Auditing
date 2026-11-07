from __future__ import annotations

import hashlib
import unittest

from auditor.graph.mg1_security_structure import extract_security_structure


def extract(source: str, language: str, path: str):
    data = source.encode()
    return extract_security_structure(
        data=data, case_id="toy", relative_path=path, language_id=language,
        file_sha256=hashlib.sha256(data).hexdigest(),
    )


class SecurityStructureTests(unittest.TestCase):
    def test_python_arguments_targets_bindings_and_uncertainty(self) -> None:
        facts = extract(
            "import subprocess as sp\n"
            "path = 'config.json'\n"
            "def f(sp, name):\n"
            "    return open(path, mode='0644'), sp.run(['tool', name]), open(f'{name}.txt'), g(*items)\n",
            "python", "main.py",
        )
        roles = {row["argument_role"] for row in facts["arguments"]}
        self.assertTrue({"POSITIONAL", "KEYWORD"} <= roles)
        flags = " ".join(row["uncertainty_flags"] for row in facts["arguments"])
        self.assertIn("DYNAMIC_F_STRING", flags)
        self.assertIn("STARRED_ARGUMENT", flags)
        self.assertIn("FILE_PATH", {row["target_type"] for row in facts["targets"]})
        self.assertIn("PERMISSION_MODE", {row["target_type"] for row in facts["targets"]})
        shadowed = [row for row in facts["bindings"] if row["binding_name"] == "sp" and row["shadowed"]]
        self.assertTrue(shadowed)

    def test_shell_options_redirection_local_variable_and_pipeline(self) -> None:
        facts = extract(
            "local_value=fixture\n"
            "env --ignore-environment tool --output result.txt < input.txt | tee final.txt\n"
            "echo $local_value\n",
            "shell", "run.sh",
        )
        self.assertIn("OPTION_FLAG", {row["argument_role"] for row in facts["arguments"]})
        self.assertIn("REDIRECTION_TARGET", {row["argument_role"] for row in facts["arguments"]})
        self.assertIn("PIPELINE_RELATION", {row["relation_type"] for row in facts["references"]})
        local = next(row for row in facts["bindings"] if row["binding_name"] == "local_value")
        self.assertEqual(local["binding_kind"], "LOCAL_VARIABLE")
        self.assertNotEqual(local["binding_kind"], "ENVIRONMENT_VARIABLE")

    def test_javascript_alias_shadow_and_dynamic_arguments(self) -> None:
        facts = extract(
            "import { exec as run } from 'child_process';\n"
            "function f(run) { run(command); fetch(`https://${host}/x`); new URL('/x', base); }\n",
            "javascript", "main.js",
        )
        self.assertTrue(any(row["binding_name"] == "run" and row["shadowed"] for row in facts["bindings"]))
        self.assertTrue(any(row["value_kind"] in {"VARIABLE", "EXPRESSION"} for row in facts["arguments"]))
        self.assertFalse(any(row["normalized_value"] == "https://${host}/x" for row in facts["targets"]))

    def test_chained_receivers_and_repeated_argument_values_have_syntactic_identity(self) -> None:
        facts = extract(
            "const clean = text.replace(/x/g, 'same').replace(/y/g, 'same').trim();\n"
            "f('same', 'same'); f(value, value);\n",
            "javascript", "archive.mjs",
        )
        arguments = facts["arguments"]
        ids = [row["argument_fact_id"] for row in arguments]
        self.assertEqual(len(ids), len(set(ids)))
        receivers = [row for row in arguments if row["argument_role"] == "RECEIVER"]
        self.assertEqual(len(receivers), 3)
        self.assertEqual(len({row["callsite_id"] for row in receivers}), 3)
        repeated_literals = [row for row in arguments if row["normalized_value"] == "same"]
        self.assertGreaterEqual(len(repeated_literals), 2)
        self.assertEqual(len({row["argument_fact_id"] for row in repeated_literals}), len(repeated_literals))
        self.assertTrue(all(row["syntactic_occurrence"] for row in arguments))

    def test_assignment_binding_walk_ignores_names_inside_attribute_target_calls(self) -> None:
        facts = extract(
            "ws.cell(row=row, value=proj['price'] if proj['price'] else '').border = thin\n"
            "a, (b, *c) = payload\n",
            "python", "generate_budget.py",
        )
        local_names = [row["binding_name"] for row in facts["bindings"] if row["binding_kind"] == "LOCAL_VARIABLE"]
        self.assertEqual(local_names, ["a", "b", "c"])
        self.assertNotIn("proj", local_names)
        self.assertNotIn("ws", local_names)
        ids = [row["binding_fact_id"] for row in facts["bindings"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_nested_config_hierarchy_is_parser_derived(self) -> None:
        fixtures = [
            ('{"outer":{"inner":1}}', "json", "config.json"),
            ("outer:\n  inner: 1\n", "yaml", "config.yaml"),
            ("[outer]\ninner = 1\n", "toml", "config.toml"),
        ]
        for source, language, path in fixtures:
            with self.subTest(language=language):
                facts = extract(source, language, path)
                self.assertIn("outer.inner", {row["binding_name"] for row in facts["bindings"]})

    def test_comments_and_strings_do_not_create_shell_commands_or_targets(self) -> None:
        facts = extract("# curl https://fixture.invalid\necho 'curl https://fixture.invalid'\n", "shell", "run.sh")
        self.assertFalse(any(row["relation_type"] == "PIPELINE_RELATION" for row in facts["references"]))
        # The quoted string is an argument to echo, not a parsed curl callsite.
        self.assertFalse(any(row.get("normalized_value") == "curl" for row in facts["references"]))


if __name__ == "__main__":
    unittest.main()
