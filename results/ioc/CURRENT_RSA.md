# Current RSA IOC Artifacts

**Published:** 2026-11-14 UTC  
**Dataset:** `Project/RSA_Data` — 100 Skills, 375 files, tree SHA-256 `c0b9ce8e58e08a6eb97fbb0c85bf28bdd8184c0f4bcddd33e666ed3da40382b2`  
**Branch/base commit:** `feat/mg1-rsa-static` / `6ab76776b4c51a36e344889a6fbae3e642062e79` (working tree dirty)

| Stage | Current run | Schema | Primary SHA-256 | Validation |
|---|---|---|---|---|
| IOC Extraction | `rsa_ioc_full_20261114_v3` | `ioc_records_v1` | `1dca03b845f92cddd2ee432829c433b2627921d3187037534d820424dce3ba91` | PASS |
| VT LIVE | `rsa_vt_live_full_20261114T074114Z` | `vt_enrichment_v1` | `dce31c9eb34b2ff70d4f64947e7f7c60f11f45d7e38e5c308b6b8c3d25041bc7` | PASS |
| IOC Graph Delta LIVE | `rsa_ioc_graph_delta_live_20261114T074114Z` | `ioc_graph_delta_v1` | nodes `e89127ba...45d48`; edges `401b745f...152b` | PASS |

Manifest paths and complete hashes are machine-readable in `current_rsa_artifacts.json`. These pointers were published only after the manifests, declared inputs, primary hashes and validation artifacts were verified.

## Validation commands

```bash
python -m auditor.ioc validate-extraction --run-dir results/ioc/rsa_ioc_full_20261114_v3 --mg2a-dir results/graph/rsa_mg2a_full_statistics_v1 --mg2b-dir results/graph/rsa_data/mg2b/full_v1
python -m auditor.ioc validate-enrichment --run-dir results/ioc/rsa_vt_live_full_20261114T074114Z --ioc-records results/ioc/rsa_ioc_full_20261114_v3/ioc_records.parquet
python -m auditor.ioc validate-graph-delta --run-dir results/ioc/rsa_ioc_graph_delta_live_20261114T074114Z --mg2a-dir results/graph/rsa_mg2a_full_statistics_v1 --mg2b-dir results/graph/rsa_data/mg2b/full_v1
```

Validators append/update evidence. For an integrity-only audit, validate a byte-for-byte temporary copy and compare the original hashes before/after, as done in `docs/ioc_artifact_cleanup_audit.md`.

## Canonical Evidence Graph handoff

Use these existing validated inputs; do not rebuild or overwrite them:

```text
results/ioc/rsa_ioc_graph_delta_live_20261114T074114Z/ioc_graph_nodes.parquet
results/ioc/rsa_ioc_graph_delta_live_20261114T074114Z/ioc_graph_edges.parquet
results/ioc/rsa_ioc_graph_delta_live_20261114T074114Z/graph_delta_manifest.json
```

There is currently no canonical merge CLI. A future consumer must validate the graph manifest hashes, preserve static/threat-intelligence uncertainty and avoid creating runtime or Skill-risk claims.

## Limitations

- IOC accuracy lacks human-verified ground truth.
- Two live lookup keys ended in terminal HTTP 400 and have no ThreatIntelReport node.
- `NOT_FOUND` is not `BENIGN`; VT counts are not benchmark ground truth.
- The graph remains a delta and does not mutate MG1/MG2/SEM artifacts.
- Hashes bind the dirty-worktree artifacts more precisely than the base commit alone.
