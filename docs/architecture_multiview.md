# Kiến trúc Multi-View cho KLTN Agent Skill Auditing

**Cập nhật:** 2026-11-14 (RSA directory adapter và VT live Full)
**Trạng thái:** Kiến trúc mục tiêu; trạng thái từng module được ghi riêng, không đồng nghĩa toàn bộ fusion đã hoàn thành.

## 1. Mục tiêu và tổng quan

Kiến trúc tách ba nguồn bằng chứng có ngữ nghĩa khác nhau: tuyên bố năng lực trong tài liệu, hành vi có thể suy ra tĩnh từ mã, và chỉ báo mạng/threat intelligence. Mọi bản ghi giữ provenance, uncertainty và schema version. Threat intelligence không phải nhãn độc hại của Skill; bằng chứng tĩnh không phải quan sát runtime.

```mermaid
flowchart TD
    S[Agent Skill bytes] --> SEM2[SEM2 Semantic Claims]
    S --> MG1[MG1 AST and Code Structure]
    MG1 --> MG2A[MG2A API and Operation Extraction]
    MG2A --> MG2B[MG2B Dataflow Mapping]
    MG2A --> MG2C[MG2C Policy Assessment]
    S --> IOCX[IOC Extraction]
    MG1 -. structural context .-> IOCX
    MG2A -. operation context .-> IOCX
    MG2B -. flow context .-> IOCX
    IOCX --> IOCN[IOC Normalization and Validation]
    IOCN --> VT[VirusTotal Existing Report Lookup]
    SEM2 --> CEG[Canonical Evidence Graph]
    MG2B --> CEG
    MG2C --> CEG
    IOCN --> DELTA[Versioned IOC Graph Delta]
    VT --> DELTA
    DELTA -. future merge .-> CEG
    CEG --> RA[Risk Auditor Agent - planned]
    RA --> SB[Sandbox Runtime Verification - planned]
    SB --> MON[Runtime Monitoring - planned]
    MON --> SUM[Audit Summary Agent - planned]
    SUM --> REPORT[Final Audit Report - planned]
```

## 2. Hợp đồng thành phần

| Thành phần | Input | Output | Trạng thái VERIFIED tại 2026-11-14 |
|---|---|---|---|
| SEM2 | `SKILL.md`, MG2 interface | `sem2_claims_v1`, candidate links | RSA Full LIVE 100/100 valid; 490 grounded claims; semantic quality review TBD |
| MG1 v2.1 | ZIP bytes, inventory | AST entities, callsites, bindings | Full artifact nguồn hiện thiếu khỏi workspace; schema/code còn có |
| MG2A | MG1 callsites/bindings | operation candidates | Python v1 còn đủ; multilingual source artifact hiện thiếu |
| MG2B | MG2A, hashed source bytes | source-sink flow candidates | Python v1 và multilingual v2 còn đủ |
| MG2C | operations, trusted policy | assessments | Full no-policy artifact còn đủ; không được hiểu là permitted |
| MG2 Unified | các delta trên | operations, flows, evidence, policy | Bundle Full v2 còn đủ và validation báo valid; hai upstream directory do manifest tham chiếu đang thiếu |
| IOC Extraction | ZIP hoặc directory bytes, optional dataset-matched MG2 | `ioc_records_v1`, trace, manifest | SkillTrustBench pilot v4 và RSA Full v3 independently valid |
| VT Enrichment | IOC đủ điều kiện | `vt_enrichment_v1` | RSA live Full independently valid: 37 requests, 34 FOUND, 1 NOT_FOUND, 2 HTTP 400 |
| IOC Graph Delta | IOC, validated VT, MG2 FKs | IOC/Observation/TI nodes và versioned edges | RSA live delta independently valid; delta-only, chưa merge graph gốc |
| Risk Auditor, Sandbox, Monitoring, Summary | canonical evidence/runtime | quyết định và báo cáo | Chưa có code tương ứng; planned |

## 3. Phân biệt các phép phân tích

- AST giữ cấu trúc cú pháp, entity, callsite và binding; nó không tự chứng minh hành vi.
- API Extraction ánh xạ callsite vào candidate như `NETWORK_SEND`; đây vẫn là syntactic/static operation candidate.
- Dataflow Mapping yêu cầu quan hệ source-to-sink có evidence steps; đồng xuất hiện không đủ.
- IOC Extraction nhận diện và chuẩn hóa literal endpoint/indicator, phân biệt tài liệu, comment, config, source và dynamic unresolved. Một URL trong README không phải endpoint đã thực thi.

## 4. Liên kết và vai trò VirusTotal

IOC chỉ gắn `operation_id` khi cùng `case_id`, normalized path và span giao nhau duy nhất. `flow_id` chỉ gắn khi operation đã xác minh và có đúng một flow cùng case/path. Semantic claims chưa được nối trực tiếp trong v1; RSA handoff đã xác minh shared tree hash/case IDs với MG2A, MG2B và IOC, nhưng future fusion vẫn phải dùng candidate interface có provenance thay vì chỉ cùng case.

VirusTotal chỉ cung cấp metadata của báo cáo có sẵn qua GET. Module không upload file/source, không submit URL scan và không biến detection count thành nhãn Skill. Mặc định hệ thống dry-run, ưu tiên domain, chặn private/reserved/credential-bearing indicators.

### Directory input và RSA

`--benchmark-dir` bổ sung một adapter read-only bên cạnh `--benchmark-zip`. Với RSA local, adapter nhận cấu trúc `Project/RSA_Data/data/skills/{benign,malicious}/<skill>/`, không follow symlink, từ chối path escape, và dùng cùng identity `rsa_<24 hex>` như `rsa_inventory_v1`. Vì vậy IOC chỉ liên kết với `rsa_mg2a_operations_v1` và `rsa_mg2b_flows_v1` khi directory tree hash trùng chính xác; MG2 SkillTrustBench không được dùng cho RSA.

## 5. Ranh giới bằng chứng

`STATIC_LITERAL`, `STATIC_RESOLVED`, operation và flow là static evidence. VT là external threat intelligence tại một thời điểm. `RUNTIME_OBSERVED` được dành riêng cho sandbox tương lai và IOC static pipeline không phát sinh trạng thái này. Không nguồn nào riêng lẻ chứng minh exfiltration thành công.

## 6. Lịch sử phiên bản

- 2026-10-23: MG2 Unified Multilang v2 hợp nhất base/delta bằng hash và provenance.
- 2026-10-27: SEM2 tách claim khỏi deterministic evidence candidates.
- 2026-11-14: thêm IOC records v1, VT enrichment v1 và IOC graph delta v1; canonical merge, Risk Auditor và runtime chain vẫn TBD.
- 2026-11-14: thêm directory input adapter; RSA Full v3 xử lý 100 Skill/375 file, trace đủ mọi skip, và tạo RSA-specific IOC graph delta, không thay đổi artifact v4.
- 2026-11-14: chạy RSA VT report-only Full với shared 4 requests/phút; 37 unique lookups hoàn tất, rồi tạo live graph delta chỉ từ VT response evidence. Không phát sinh runtime evidence hoặc risk label.

