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

### Archive và directory input

Hai adapter giữ cùng IOC schema nhưng khác input contract:

- `--benchmark-zip` giữ tương thích SkillTrustBench và chỉ đọc member bytes.
- `--benchmark-dir` đọc regular file trực tiếp, không tạo ZIP và không sửa dataset. Adapter nhận RSA layout hoặc flat/single Skill directory, sinh case ID quyết định từ relative Skill root, không follow symlink, kiểm tra resolved path nằm trong dataset root, băm tree/file, và re-check hash sau read để phát hiện thay đổi giữa inventory/extraction.
- Với RSA layout, case ID dùng đúng thuật toán `rsa_inventory_v1`; Full tree hash phải trùng RSA MG2A/MG2B trước khi link. Hai context directory phải được truyền bằng `--mg2a-dir` và `--mg2b-dir`; `--mg2-dir` chỉ dành cho unified SkillTrustBench.

File quá giới hạn, invalid UTF-8, symlink/path escape và extension không hỗ trợ được ghi riêng trong `extraction_failures.json`; không lỗi nào bị silently skipped.

## VirusTotal policy

Chỉ dùng API v3 GET report: `/domains/{domain}`, `/ip_addresses/{ip}`, `/urls/{base64url-no-padding}`. Không có code upload file hay submit scan. Live cần đồng thời CLI `--live-opt-in`, `VT_ENABLED=true`, `VT_DRY_RUN=false`, `VT_ALLOW_EXTERNAL_QUERY=true`, official base URL và key không-placeholder.

Privacy gate chặn loopback/private/reserved/non-global IP, localhost/internal/reserved test domains, URL có credentials hoặc secret-like query. Mặc định URL lookup hạ xuống domain. Full URL lookup phải bật riêng.

## Quota, keys và cache

`VT_API_KEYS` nhận số key tùy ý. Artifact chỉ dùng slot `key_01...`; secret bị loại khỏi repr/trace/manifest. 429 luôn cooldown theo `Retry-After`; chỉ failover nếu `VT_KEYS_INDEPENDENT_QUOTA=true` do chủ tài khoản xác nhận. Shared/unknown quota dừng pending. 401/403 đánh dấu invalid và không rotate để vượt policy. 5xx/network retry có giới hạn.

RSA dùng hai key, tối đa 4 request/phút cho từng key nhưng shared pool vẫn chỉ 4 request/phút, `VT_CONCURRENCY=1`, và `VT_KEYS_INDEPENDENT_QUOTA=false`. `quota_state.json` lưu rolling timestamps, day/month counters, cooldown và slot state nhưng không lưu key. State và cache được tái dùng với `--resume`; đổi key không làm tăng shared budget. Mọi outbound attempt được tính trước transport, nên timeout/retry cũng tiêu global budget. Dry-run báo cả eligible record occurrences và unique lookup keys sau privacy normalization/dedup.

Cache key là `(ioc_type, canonical_value, virustotal, report)` với TTL và in-run dedup. Cache/report không chứa key. 404 nghĩa là không có báo cáo, không phải an toàn. Detection counts là provider metadata, không phải malicious Skill label.

HTTP 400 từ report GET được giữ là terminal provider rejection và checkpoint/cache để resume không tiêu quota lặp lại; nó không được chuyển thành NOT_FOUND hoặc safety evidence. Graph delta chỉ xuất ThreatIntelReport cho response `FOUND`/`NOT_FOUND`, không xuất report node cho privacy skip, unsupported type hoặc HTTP error.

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

**OBSERVED RSA Full v3:** 100 case/375 file trong tree; 373 file đọc, 368 file decode, 165 file có IOC; 587 IOC records, 107 operation links và 27 flow links. Năm file invalid UTF-8 và hai file unsupported type được ghi trong cả failure artifact và JSONL trace. Đây là coverage/integrity observation, không phải detection accuracy.

**OBSERVED RSA VT live 2026-11-14:** 399 eligible occurrences rút gọn thành 37 lookup keys. Report-only run gửi 37 HTTP attempts theo shared 4/phút: 34 FOUND, 1 NOT_FOUND, 2 HTTP 400, 0 HTTP 429 và 0 pending; independent validation pass. 188 occurrences bị privacy/type gate loại. Không có file upload, URL submission, key rotation, runtime execution hoặc `RUNTIME_OBSERVED`. Kết quả VT là time-scoped intelligence, không phải nhãn Skill.

## Artifact retention và current pointer

Artifact hiện hành được chọn bằng manifest/schema, validation, primary hash và dependency audit, không theo tên phiên bản đơn thuần. `CURRENT_RSA.md` và `current_rsa_artifacts.json` trỏ tới extraction v3, VT live và live graph delta đã validate. Failed/iterative pilots, smoke tests và artifact được research decisions trích dẫn là research evidence. Superseded runs có manifest/trace không bao giờ là automatic delete candidate; archive phải di chuyển nguyên dependency group, giữ manifest bất biến và thêm sidecar old-path/new-path + pre/post hashes.

Phase B ngày 2026-11-14 đã áp dụng policy này cho đúng hai RSA v1/v2 dependency groups: 8 directories/4.560.511 bytes được move, không delete; mọi file hash khớp. Historical manifest paths không bị sửa. `archive_manifest.json` là compatibility sidecar, còn validators nhận archived paths rõ ràng.

