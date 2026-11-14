# Phương pháp IOC Extraction và Threat Intelligence

**Ngày:** 2026-11-14  
**Trạng thái:** PROPOSED; implementation/pilot hiện có, chưa có human-verified IOC ground truth.

## Mục tiêu và research boundary

Module tạo bằng chứng mạng có provenance từ bytes tĩnh của Skill. Nó không chạy package, không mở URL, không resolve DNS và mặc định không gửi dữ liệu ra ngoài. Precision/recall không được báo cáo trước khi có tập tham chiếu do người đánh giá xác minh.

## Taxonomy và pipeline

Các loại v1: `URL`, `DOMAIN`, `IP_ADDRESS`, `HOST_PORT`, `ENDPOINT_PATH`, `DYNAMIC_ENDPOINT`. Pipeline quyết định là `EXTRACT -> NORMALIZE -> CLASSIFY -> DEDUPLICATE -> LINK_CONTEXT -> VALIDATE -> PERSIST`.

- Python string literals được định vị bằng AST; JSON/YAML/TOML/config, JS, Shell và tài liệu dùng bounded lexical extraction. Regex là bổ trợ và standalone-domain có TLD filter để giảm dotted-identifier false positives.
- URL được hạ scheme/host, IDNA-normalize, bỏ default port/fragment và giữ query cho provenance. Domain/IP/endpoint có thể được dẫn xuất từ URL nhưng mang cờ uncertainty.
- ID là SHA-256 ổn định trên case, path, type, normalized value, complete span và source SHA-256. Dedup chỉ loại bản ghi cùng occurrence; không làm mất provenance lặp ở vị trí khác.
- Dynamic expression chỉ nhận marker băm `unresolved:*`; module không tự dựng URL còn thiếu.

## Provenance và association

Mỗi IOC giữ file SHA-256, line/column span và `evidence_ref`. Operation association đòi same-case + same-path + unique overlapping span. Flow association đòi operation link trước và unique same-case/path flow. Không link chỉ vì cùng Skill. Source hash mismatch, orphan/cross-case FK và duplicate ID làm validation fail.

## VirusTotal policy

Chỉ dùng API v3 GET report: `/domains/{domain}`, `/ip_addresses/{ip}`, `/urls/{base64url-no-padding}`. Không có code upload file hay submit scan. Live cần đồng thời CLI `--live-opt-in`, `VT_ENABLED=true`, `VT_DRY_RUN=false`, `VT_ALLOW_EXTERNAL_QUERY=true`, official base URL và key không-placeholder.

Privacy gate chặn loopback/private/reserved/non-global IP, localhost/internal/reserved test domains, URL có credentials hoặc secret-like query. Mặc định URL lookup hạ xuống domain. Full URL lookup phải bật riêng.

## Quota, keys và cache

`VT_API_KEYS` nhận số key tùy ý. Artifact chỉ dùng slot `key_01...`; secret bị loại khỏi repr/trace/manifest. 429 luôn cooldown theo `Retry-After`; chỉ failover nếu `VT_KEYS_INDEPENDENT_QUOTA=true` do chủ tài khoản xác nhận. Shared/unknown quota dừng pending. 401/403 đánh dấu invalid và không rotate để vượt policy. 5xx/network retry có giới hạn.

Cache key là `(ioc_type, canonical_value, virustotal, report)` với TTL và in-run dedup. Cache/report không chứa key. 404 nghĩa là không có báo cáo, không phải an toàn. Detection counts là provider metadata, không phải malicious Skill label.

## Artifacts, trace và errors

- `ioc_records.parquet`: `ioc_records_v1`.
- `vt_enrichment.parquet`: `vt_enrichment_v1`.
- `pipeline_events.jsonl`: hành động thực tế, redacted.
- `manifest.json`/`vt_manifest.json`: input/output hashes, scope, count, quota/runtime status.
- graph delta: `ioc_graph_delta_v1`, không sửa graph cũ.

Các trạng thái giữ riêng invalid input, privacy skip, not found, auth error, rate limit/pending quota, provider 5xx, network timeout và dry-run eligibility. Validator độc lập tái đọc schema, IDs, source inventory, MG2 foreign keys và hashes.

## Kế hoạch đánh giá khoa học

PROPOSED: lấy mẫu phân tầng theo language/source kind/IOC type; hai reviewer độc lập đánh giá correctness của value, type, span, source-kind và operation/flow link; adjudicate disagreement; báo precision theo trường và coverage denominator. Recall cần một tập file được annotate exhaustively, không suy từ output detector. Đánh giá thêm runtime, cache ratio, privacy skips, parser failures và ablation AST/context/regex.

## Hạn chế

Không có general symbolic string solver, DNS resolution, runtime observation hay public-suffix database đầy đủ. JS/Shell/config hiện chủ yếu lexical; standalone domain vẫn là heuristic. Pilot không chứng minh độ chính xác trên toàn corpus. Hai upstream directory MG1 v2.1 và MG2A multilingual v2 được manifest MG2 Unified tham chiếu hiện thiếu, nên integration dùng bundle Unified còn tồn tại và hash validation của nó.

