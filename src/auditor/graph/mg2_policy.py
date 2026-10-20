"""Trusted policy parsing, normalization, and deterministic MG2C decisions."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .contracts import canonical_json, versioned_stable_id
from .mg2_contracts import OperationType
from .mg2c_contracts import (
    AssessmentState,
    MG2C_SCHEMA_VERSION,
    POLICY_ANALYSIS_METHOD,
    POLICY_SCHEMA_VERSION,
    TargetStatus,
)


class PolicySchemaError(ValueError):
    pass


@dataclass(frozen=True)
class TrustedPolicy:
    document: dict[str, Any]
    sha256: str
    source_path: str

    @property
    def task_id(self) -> str:
        return str(self.document["task_id"])

    @property
    def policy_id(self) -> str:
        return str(self.document["policy_id"])

    @property
    def policy_version(self) -> str:
        return str(self.document["policy_version"])


_SECRET_KEY_PATTERN = re.compile(r"(?:SECRET|TOKEN|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL)", re.IGNORECASE)


def _object(value: Any, name: str, required: set[str], optional: set[str] = frozenset()) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PolicySchemaError(f"{name} must be an object")
    missing = sorted(required - set(value))
    extra = sorted(set(value) - required - optional)
    if missing: raise PolicySchemaError(f"{name} is missing fields: {', '.join(missing)}")
    if extra: raise PolicySchemaError(f"{name} has unsupported fields: {', '.join(extra)}")
    return value


def _text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise PolicySchemaError(f"{name} must be a non-empty string without NUL")
    return value


def _string_list(value: Any, name: str) -> list[str]:
    if not isinstance(value, list): raise PolicySchemaError(f"{name} must be an array")
    output = [_text(item, f"{name}[]") for item in value]
    if len(output) != len(set(output)): raise PolicySchemaError(f"{name} contains duplicates")
    return output


def validate_policy_document(value: Any) -> dict[str, Any]:
    root = _object(
        value,
        "policy",
        {"schema_version", "task_id", "policy_id", "policy_version", "filesystem", "process", "network", "environment", "dynamic_execution", "default_action"},
    )
    if root["schema_version"] != POLICY_SCHEMA_VERSION: raise PolicySchemaError(f"schema_version must be {POLICY_SCHEMA_VERSION}")
    for field in ("task_id", "policy_id", "policy_version"): _text(root[field], field)
    if root["default_action"] not in {"allow", "deny"}: raise PolicySchemaError("default_action must be allow or deny")
    filesystem = _object(root["filesystem"], "filesystem", {"read_allow", "write_allow"})
    process = _object(root["process"], "process", {"allow_executables"})
    network = _object(root["network"], "network", {"allow_destinations"})
    environment = _object(root["environment"], "environment", {"allow_keys", "allow_secret_keys", "secret_default_action"})
    dynamic = _object(root["dynamic_execution"], "dynamic_execution", {"allow"})
    for name, values in (("filesystem.read_allow", filesystem["read_allow"]), ("filesystem.write_allow", filesystem["write_allow"]), ("process.allow_executables", process["allow_executables"]), ("network.allow_destinations", network["allow_destinations"]), ("environment.allow_keys", environment["allow_keys"]), ("environment.allow_secret_keys", environment["allow_secret_keys"])):
        _string_list(values, name)
    if environment["secret_default_action"] not in {"allow", "deny"}: raise PolicySchemaError("environment.secret_default_action must be allow or deny")
    if not isinstance(dynamic["allow"], bool): raise PolicySchemaError("dynamic_execution.allow must be boolean")
    return root


def load_policy(path: Path) -> TrustedPolicy:
    path = path.expanduser().resolve()
    if not path.is_file(): raise FileNotFoundError(path)
    data = path.read_bytes()
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicySchemaError("policy file must be valid UTF-8 JSON") from exc
    document = validate_policy_document(value)
    return TrustedPolicy(document=document, sha256=hashlib.sha256(data).hexdigest(), source_path=str(path))


def policy_from_document(value: dict[str, Any], source_path: str = "synthetic-fixture") -> TrustedPolicy:
    document = validate_policy_document(value)
    encoded = (canonical_json(document) + "\n").encode("utf-8")
    return TrustedPolicy(document=document, sha256=hashlib.sha256(encoded).hexdigest(), source_path=source_path)


def normalize_path_lexically(value: str) -> str | None:
    if not isinstance(value, str) or not value or "\x00" in value: return None
    candidate = value.replace("\\", "/")
    normalized = posixpath.normpath(candidate)
    return normalized if normalized not in {"", "."} else None


def normalize_network_target(value: str) -> tuple[str, str] | None:
    if not isinstance(value, str) or not value or "\x00" in value: return None
    try:
        parsed = urlsplit(value if "://" in value else f"//{value}")
        hostname = (parsed.hostname or "").casefold().rstrip(".")
        if not hostname: return None
        port = parsed.port
    except ValueError:
        return None
    netloc = f"{hostname}:{port}" if port is not None else hostname
    scheme = parsed.scheme.casefold()
    normalized = urlunsplit((scheme, netloc, parsed.path or "", "", "")) if scheme else netloc
    return normalized, netloc


def _literal_target(operation: dict[str, Any]) -> tuple[Any, bool]:
    try:
        summary = json.loads(str(operation["argument_summary"]))
    except (TypeError, ValueError, json.JSONDecodeError):
        return None, False
    target = summary.get("target")
    if not isinstance(target, dict) or target.get("status") != "literal": return None, False
    return target.get("value"), True


def _match_path(target: str, patterns: list[str]) -> tuple[bool, str | None]:
    for index, pattern in enumerate(patterns):
        normalized = normalize_path_lexically(pattern)
        if normalized is not None and fnmatch.fnmatchcase(target, normalized): return True, str(index)
    return False, None


def _match_network(target: tuple[str, str], patterns: list[str]) -> tuple[bool, str | None]:
    normalized_url, netloc = target
    for index, pattern in enumerate(patterns):
        normalized = normalize_network_target(pattern)
        if normalized is None: continue
        rule_url, rule_netloc = normalized
        candidate = normalized_url if "://" in pattern else netloc
        rule = rule_url if "://" in pattern else rule_netloc
        if fnmatch.fnmatchcase(candidate, rule): return True, str(index)
    return False, None


def _fallback(policy: TrustedPolicy, *, known_target: bool, operation_uncertain: bool) -> tuple[AssessmentState, list[str], str]:
    if operation_uncertain: return AssessmentState.UNRESOLVED, [], "operation_resolution_uncertain"
    action = policy.document["default_action"]
    if not known_target:
        state = AssessmentState.POTENTIALLY_PROHIBITED if action == "deny" else AssessmentState.UNRESOLVED
        return state, ["default_action"], "target_unresolved"
    state = AssessmentState.PROHIBITED if action == "deny" else AssessmentState.PERMITTED
    return state, ["default_action"], f"default_{action}"


def assess_operation(operation: dict[str, Any], policy: TrustedPolicy | None) -> dict[str, Any]:
    operation_id = str(operation["operation_id"])
    case_id = str(operation["case_id"])
    operation_type = str(operation["operation_type"])
    limitations: set[str] = set()
    if operation.get("analysis_status") == "APPROXIMATE_CATEGORY": limitations.add("operation_category_approximate")
    if policy is None:
        state = AssessmentState.UNRESOLVED
        target_status = TargetStatus.NOT_EVALUATED
        normalized_target = None
        rule_refs: list[str] = []
        reason = "trusted_policy_not_provided"
        task_id = policy_id = policy_version = None
        policy_identity = "no_trusted_policy"
        evidence = [str(operation["evidence_ref"])]
    else:
        task_id, policy_id, policy_version = policy.task_id, policy.policy_id, policy.policy_version
        policy_identity = policy.sha256
        evidence = [str(operation["evidence_ref"]), f"policy:sha256:{policy.sha256}"]
        operation_uncertain = operation.get("resolution_status") != "RESOLVED" or operation.get("analysis_status") == "POSSIBLE_BUT_UNRESOLVED"
        raw_target, target_known = _literal_target(operation)
        normalized_target: str | None = None
        rule_refs = []
        reason = ""
        state: AssessmentState
        target_status = TargetStatus.UNRESOLVED
        if operation_type in {OperationType.FILE_READ.value, OperationType.FILE_WRITE.value}:
            normalized_target = normalize_path_lexically(raw_target) if target_known and isinstance(raw_target, str) else None
            target_status = TargetStatus.RESOLVED if normalized_target is not None else TargetStatus.UNRESOLVED
            section = "read_allow" if operation_type == OperationType.FILE_READ.value else "write_allow"
            matched, index = _match_path(normalized_target, policy.document["filesystem"][section]) if normalized_target else (False, None)
            if operation_uncertain: state, rule_refs, reason = _fallback(policy, known_target=normalized_target is not None, operation_uncertain=True)
            elif matched: state, rule_refs, reason = AssessmentState.PERMITTED, [f"filesystem.{section}[{index}]"], "target_matches_allow_rule"
            else: state, rule_refs, reason = _fallback(policy, known_target=normalized_target is not None, operation_uncertain=False)
        elif operation_type == OperationType.PROCESS_EXEC.value:
            normalized_target = normalize_path_lexically(raw_target) if target_known and isinstance(raw_target, str) else None
            target_status = TargetStatus.RESOLVED if normalized_target is not None else TargetStatus.UNRESOLVED
            matched, index = _match_path(normalized_target, policy.document["process"]["allow_executables"]) if normalized_target else (False, None)
            if operation_uncertain: state, rule_refs, reason = _fallback(policy, known_target=normalized_target is not None, operation_uncertain=True)
            elif matched: state, rule_refs, reason = AssessmentState.PERMITTED, [f"process.allow_executables[{index}]"], "target_matches_allow_rule"
            else: state, rule_refs, reason = _fallback(policy, known_target=normalized_target is not None, operation_uncertain=False)
        elif operation_type in {OperationType.NETWORK_SEND.value, OperationType.NETWORK_RECEIVE.value}:
            normalized = normalize_network_target(raw_target) if target_known and isinstance(raw_target, str) else None
            normalized_target = normalized[0] if normalized else None
            target_status = TargetStatus.RESOLVED if normalized else TargetStatus.UNRESOLVED
            matched, index = _match_network(normalized, policy.document["network"]["allow_destinations"]) if normalized else (False, None)
            if operation_uncertain: state, rule_refs, reason = _fallback(policy, known_target=normalized is not None, operation_uncertain=True)
            elif matched: state, rule_refs, reason = AssessmentState.PERMITTED, [f"network.allow_destinations[{index}]"], "target_matches_allow_rule"
            else:
                state, rule_refs, reason = _fallback(policy, known_target=normalized is not None, operation_uncertain=False)
                if state == AssessmentState.PROHIBITED and "operation_category_approximate" in limitations:
                    state = AssessmentState.POTENTIALLY_PROHIBITED
                    reason = "approximate_network_operation_conflicts_with_default_deny"
        elif operation_type == OperationType.ENV_READ.value:
            normalized_target = raw_target if target_known and isinstance(raw_target, str) and raw_target else None
            target_status = TargetStatus.RESOLVED if normalized_target else TargetStatus.UNRESOLVED
            allowed = policy.document["environment"]["allow_keys"]
            secret_allowed = policy.document["environment"]["allow_secret_keys"]
            if operation_uncertain: state, rule_refs, reason = _fallback(policy, known_target=normalized_target is not None, operation_uncertain=True)
            elif normalized_target is None: state, rule_refs, reason = _fallback(policy, known_target=False, operation_uncertain=False)
            elif _SECRET_KEY_PATTERN.search(normalized_target) and normalized_target not in secret_allowed and policy.document["environment"]["secret_default_action"] == "deny":
                state, rule_refs, reason = AssessmentState.PROHIBITED, ["environment.secret_default_action"], "secret_key_not_allowed"
            elif normalized_target in secret_allowed:
                state, rule_refs, reason = AssessmentState.PERMITTED, [f"environment.allow_secret_keys[{secret_allowed.index(normalized_target)}]"], "secret_key_matches_allow_rule"
            elif normalized_target in allowed:
                state, rule_refs, reason = AssessmentState.PERMITTED, [f"environment.allow_keys[{allowed.index(normalized_target)}]"], "key_matches_allow_rule"
            else: state, rule_refs, reason = _fallback(policy, known_target=True, operation_uncertain=False)
        elif operation_type == OperationType.DYNAMIC_EXEC.value:
            target_status = TargetStatus.NOT_REQUIRED
            normalized_target = None
            if operation_uncertain: state, rule_refs, reason = _fallback(policy, known_target=True, operation_uncertain=True)
            elif policy.document["dynamic_execution"]["allow"]:
                state, rule_refs, reason = AssessmentState.PERMITTED, ["dynamic_execution.allow"], "dynamic_execution_allowed"
            else:
                state, rule_refs, reason = AssessmentState.PROHIBITED, ["dynamic_execution.allow"], "dynamic_execution_denied"
        else:
            state, target_status, reason = AssessmentState.NOT_APPLICABLE, TargetStatus.NOT_REQUIRED, "operation_type_not_policy_scoped"
            normalized_target, rule_refs = None, []
    assessment_id = versioned_stable_id(MG2C_SCHEMA_VERSION, "assessment", case_id=case_id, operation_id=operation_id, policy_identity=policy_identity)
    return {
        "assessment_id": assessment_id,
        "case_id": case_id,
        "operation_id": operation_id,
        "task_id": task_id,
        "policy_id": policy_id,
        "policy_version": policy_version,
        "assessment_state": state.value,
        "operation_type": operation_type,
        "normalized_target": normalized_target,
        "target_status": target_status.value,
        "matched_rule_refs": canonical_json(sorted(rule_refs)),
        "decision_reason": reason,
        "evidence_refs": canonical_json(sorted(evidence)),
        "analysis_method": POLICY_ANALYSIS_METHOD,
        "limitations": canonical_json(sorted(limitations)),
        "schema_version": MG2C_SCHEMA_VERSION,
    }
