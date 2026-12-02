# IOC Artifact Cleanup Audit

**Audit date:** 2026-11-14  
**Scope:** recursive content and dependency audit of `results/ioc/`  
**Branch/base commit:** `feat/mg1-rsa-static` / `6ab76776b4c51a36e344889a6fbae3e642062e79`  
**Status:** Phase B archive complete; 8 approved directories moved, 0 deleted.

## Outcome

`results/ioc/` contains 27 top-level run directories and 13,293,001 bytes (12.68 MiB). Every run has a manifest, expected primary payload and validation file. Older v1–v3 pilot manifests sometimes still say `pending_independent_validation` although their validation JSON says `valid=true`; these are retained as historical evidence and flagged `COMPLETE_STALE_MANIFEST_VALIDATION` rather than silently repaired.

| Classification | Count | Size | Action |
|---|---:|---:|---|
| KEEP_ACTIVE | 3 | 2.68 MiB | Protected in place; published through `CURRENT_RSA.md` |
| KEEP_RESEARCH_EVIDENCE | 16 | 5.64 MiB | Retained in place |
| ARCHIVED | 8 | 4.35 MiB | Moved intact to `results/ioc_archive/rsa_pre_live_20261114/` |
| DELETE_CANDIDATE | 0 | 0 bytes | No safe deletion identified |
| REVIEW_REQUIRED | 0 | 0 bytes | None after manifest/hash/dependency audit |

The 4.35 MiB was moved out of `results/ioc/`; disk usage is unchanged because this was an archive move, not deletion. No manifest, trace, validation, quota ledger, cache or provenance-bearing run was deleted.

## Per-run classification

`References` is the number of inbound artifact dependencies plus exact external run-ID references. Detailed dependencies, candidate hash aliases, paths and all primary SHA-256 values are in `results/ioc/artifact_inventory.json`.

| Folder | Type | Dataset | Validation | Size | References | Decision | Reason |
|---|---|---|---|---:|---:|---|---|
| `ioc_graph_delta_pilot_20261114_v1` | IOC_GRAPH_DELTA | SkillTrustBench | PASS; manifest stale | 0.49 MiB | 0 | KEEP_RESEARCH_EVIDENCE | Downstream evidence for false-positive pilot v1 |
| `ioc_graph_delta_pilot_20261114_v2` | IOC_GRAPH_DELTA | SkillTrustBench | PASS; manifest stale | 0.06 MiB | 0 | KEEP_RESEARCH_EVIDENCE | Pilot method-evolution evidence |
| `ioc_graph_delta_pilot_20261114_v3` | IOC_GRAPH_DELTA | SkillTrustBench | PASS; manifest stale | 0.19 MiB | 0 | KEEP_RESEARCH_EVIDENCE | Pilot method-evolution evidence |
| `ioc_graph_delta_pilot_20261114_v4` | IOC_GRAPH_DELTA | SkillTrustBench | PASS; manifest stale | 0.19 MiB | 1 | KEEP_RESEARCH_EVIDENCE | Research decision citation |
| `ioc_offline_pilot_20261114_v1` | IOC_EXTRACTION | SkillTrustBench | PASS; manifest stale | 1.37 MiB | 2 | KEEP_RESEARCH_EVIDENCE | Unique standalone-domain false-positive evidence |
| `ioc_offline_pilot_20261114_v2` | IOC_EXTRACTION | SkillTrustBench | PASS; manifest stale | 0.17 MiB | 2 | KEEP_RESEARCH_EVIDENCE | Filter/coverage evolution evidence |
| `ioc_offline_pilot_20261114_v3` | IOC_EXTRACTION | SkillTrustBench | PASS; manifest stale | 0.59 MiB | 2 | KEEP_RESEARCH_EVIDENCE | Context-linking experiment |
| `ioc_offline_pilot_20261114_v4` | IOC_EXTRACTION | SkillTrustBench | PASS | 0.59 MiB | 3 | KEEP_RESEARCH_EVIDENCE | Current cited SkillTrustBench pilot |
| `ioc_vt_dry_run_20261114_v1` | VT_DRY_RUN | SkillTrustBench | PASS; manifest stale | 0.69 MiB | 1 | KEEP_RESEARCH_EVIDENCE | Preserves v1 privacy/dedup result |
| `ioc_vt_dry_run_20261114_v2` | VT_DRY_RUN | SkillTrustBench | PASS; manifest stale | 0.08 MiB | 1 | KEEP_RESEARCH_EVIDENCE | Preserves v2 privacy/dedup result |
| `ioc_vt_dry_run_20261114_v3` | VT_DRY_RUN | SkillTrustBench | PASS; manifest stale | 0.25 MiB | 1 | KEEP_RESEARCH_EVIDENCE | Preserves v3 privacy/dedup result |
| `ioc_vt_dry_run_20261114_v4` | VT_DRY_RUN | SkillTrustBench | PASS | 0.25 MiB | 2 | KEEP_RESEARCH_EVIDENCE | Research decision citation |
| `rsa_ioc_full_20261114_v1` | IOC_EXTRACTION | RSA | PASS | 1.12 MiB | 3 | ARCHIVED | Moved intact with v1 dependency group |
| `rsa_ioc_full_20261114_v2` | IOC_EXTRACTION | RSA | PASS | 1.12 MiB | 3 | ARCHIVED | Moved intact with v2 dependency group |
| `rsa_ioc_full_20261114_v3` | IOC_EXTRACTION | RSA | PASS | 1.12 MiB | 7 | KEEP_ACTIVE | Current extraction and live input |
| `rsa_ioc_graph_delta_full_20261114_v1` | IOC_GRAPH_DELTA | RSA | PASS; manifest stale | 0.30 MiB | 0 | ARCHIVED | Moved intact with v1 dependency group |
| `rsa_ioc_graph_delta_full_20261114_v2` | IOC_GRAPH_DELTA | RSA | PASS | 0.30 MiB | 0 | ARCHIVED | Moved intact with v2 dependency group |
| `rsa_ioc_graph_delta_full_20261114_v3` | IOC_GRAPH_DELTA | RSA | PASS | 0.30 MiB | 1 | KEEP_RESEARCH_EVIDENCE | Cited validated pre-live baseline |
| `rsa_ioc_graph_delta_live_20261114T074114Z` | IOC_GRAPH_DELTA | RSA | PASS | 0.27 MiB | 3 | KEEP_ACTIVE | Current validated live graph delta |
| `rsa_ioc_smoke_20261114_v1` | IOC_EXTRACTION | RSA | PASS | 0.04 MiB | 2 | KEEP_RESEARCH_EVIDENCE | Directory adapter smoke evidence |
| `rsa_vt_dry_run_full_20261114_v1` | VT_DRY_RUN | RSA | PASS | 0.38 MiB | 1 | ARCHIVED | Moved intact with extraction v1 |
| `rsa_vt_dry_run_full_20261114_v2` | VT_DRY_RUN | RSA | PASS | 0.38 MiB | 0 | ARCHIVED | Moved intact with extraction v1 |
| `rsa_vt_dry_run_full_20261114_v3` | VT_DRY_RUN | RSA | PASS | 0.38 MiB | 1 | ARCHIVED | Moved intact with extraction v2 |
| `rsa_vt_dry_run_full_20261114_v4` | VT_DRY_RUN | RSA | PASS | 0.38 MiB | 0 | ARCHIVED | Moved intact with extraction v2 |
| `rsa_vt_dry_run_full_20261114_v5` | VT_DRY_RUN | RSA | PASS | 0.38 MiB | 2 | KEEP_RESEARCH_EVIDENCE | Cited validated pre-live baseline |
| `rsa_vt_dry_run_smoke_20261114_v1` | VT_DRY_RUN | RSA | PASS | 0.01 MiB | 0 | KEEP_RESEARCH_EVIDENCE | Privacy/dedup smoke evidence |
| `rsa_vt_live_full_20261114T074114Z` | VT_LIVE | RSA | PASS | 1.29 MiB | 4 | KEEP_ACTIVE | Current validated live enrichment |

## Dependency findings

- Active chain: extraction v3 -> VT live -> live Graph Delta. Graph inputs are SHA-bound; the VT manifest also names extraction v3 explicitly.
- Extraction v1, v2 and v3 have byte-identical `ioc_records.parquet`, but their manifests/traces differ. They are not DELETE candidates.
- Pre-live graph v1/v2/v3 payloads are byte-identical, but each manifest binds a different VT input hash. They are not interchangeable provenance records.
- SkillTrustBench pilot v3/v4 extraction and graph payloads include byte-identical pairs, but v4 adds independently recorded validation/trace evidence and is cited by DEC-2026-035.
- Exact external references were found in implementation history, pipeline traceability and research decisions. No source/test/config runtime dependency targets an archive candidate.
- Eight archive candidates form two indivisible groups because old VT manifests contain relative input paths and graph manifests bind input hashes.

## Archive migration — executed

Destination: `results/ioc_archive/rsa_pre_live_20261114/`.

1. V1 group moved together: extraction v1, dry-runs v1/v2 and graph delta v1.
2. V2 group moved together: extraction v2, dry-runs v3/v4 and graph delta v2.
3. Complete file-level pre-move hashes, sizes and tree hashes were captured; every post-move file matched.
4. `archive_manifest.json` maps old path to new path without rewriting historical manifests or traces.
5. Four archived VT manifests retain old `results/ioc/...` input strings as immutable provenance. They are resolved operationally by the archive sidecar and explicit validator arguments; there are no unresolved current/runtime references.
6. Active-chain and archived-chain validators passed on byte-for-byte temporary copies.

Potential impact: consumers using hard-coded old paths must read the archive sidecar. The current v3/live chain is unaffected.

## Safe cleanup actually performed

- Created the inventory, current pointers, archive manifest and this audit report.
- Moved exactly 8 approved run directories; deleted none.
- No cache, ledger, trace, manifest, validation or temporary file under `results/ioc/` was deleted.
- No VirusTotal request, extraction or benchmark code execution occurred.

## Integrity validation

The three KEEP_ACTIVE directories are validated on byte-for-byte temporary copies because the validators append/update validation evidence. Original active hashes are captured in the inventory and compared after validation. Results and post-audit checks are recorded after execution below.

- IOC Extraction copy: PASS, 587 records, no errors.
- VT LIVE copy: PASS, 587 records, no errors.
- Graph Delta LIVE copy: PASS, 1,734 nodes/1,703 edges, no errors.
- Original active tree hashes were unchanged before/after validation:
  - extraction v3: `824bef85ab0576d147be0a68c7ef48d4fc5d74e72d0ac76363abcfb19556c974`;
  - VT live: `d731a5bcca852efea1909f96031fa40492612cd1c103b8bbb7e7c1e1fb8b5687`;
  - graph live: `d5bd46d05daad07c928d3e6c62ee1ea11a8529860e768200b53d78c2e763e35d`.
- All three current pointers exist and their primary SHA-256 values match.
- Dataset, RSA MG2A and RSA MG2B dependencies exist; no active input is missing.
- The temporary validation copy was removed after its resolved path was verified inside the workspace.
- Archive file integrity: 8/8 directories and every contained file matched pre/post SHA-256; total 4,560,511 bytes.
- Archived-chain validation on copies: extraction 2/2 PASS, VT dry-run 4/4 PASS, graph delta 2/2 PASS.
- Final inventory: 19 directories remain under `results/ioc`, 8 are recorded as ARCHIVED, and all 16 KEEP_RESEARCH_EVIDENCE directories remain in place.

Repository tests and `git diff --check` are reported in the task handoff. No external API call occurred during audit.

Final checks:

- IOC unit tests: 29 passed.
- Full repository tests: 354 passed, 1 skipped, 172 warnings, 20 subtests passed.
- `git diff --check`: exit 0; only existing LF/CRLF conversion warnings were emitted.
- Inventory/current-pointer JSON parse and pointer existence checks: PASS.
- VirusTotal HTTP requests during this audit: 0.

