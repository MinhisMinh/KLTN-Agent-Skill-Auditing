# Security Action & Behavior Catalog

**Cập nhật:** 2026-11-14. Catalog này mô tả hỗ trợ thực sự trong source; không phải runtime capability claim.

Ba mức bằng chứng: (1) syntactic operation candidate từ MG2A; (2) statically supported dependency từ MG2B; (3) runtime observed behavior—chưa có module production trong repository.

| Action | Ý nghĩa/pattern tiêu biểu | Parser/language | Evidence yêu cầu | Module/downstream | Trạng thái và hạn chế |
|---|---|---|---|---|---|
| `FILE_READ` | `open`, `Path.read_*`, Node fs read, Shell `cat/head/...` | Python; Shell/JS/TS v2 | resolved/bounded callsite | MG2A -> MG2B/MG3/MG5 | Implemented candidate; path/direction có thể unresolved |
| `FILE_WRITE` | write/open mode, Node fs write, redirection | Python; Shell/JS/TS v2 | callsite/redirection evidence | MG2A -> MG2B/MG3/MG5 | Implemented candidate; không chứng minh write thành công |
| `ENV_READ` | environment lookup | Python; JS/Shell bounded | callsite/binding | MG2A -> MG2B | Implemented candidate |
| `NETWORK_SEND` | `requests.post`, fetch POST, curl/upload | Python; Shell/JS/TS v2 | API/command resolution | MG2A -> MG2B/IOC | Implemented candidate; HTTP method/transfer có thể approximate |
| `NETWORK_RECEIVE` | GET/download/response-oriented APIs | Python; Shell/JS/TS v2 | API/command resolution | MG2A -> MG2B/IOC | Implemented candidate; receipt/success không observed |
| `PROCESS_EXEC` | subprocess/process spawn/Shell execution | Python; Shell/JS/TS v2 | callsite + command evidence | MG2A -> MG2B/MG3 | Implemented candidate; target thường unresolved |
| `DYNAMIC_EXEC` | `eval`/dynamic code execution | Python; Shell/JS/TS v2 | resolved callsite | MG2A -> MG2B/MG3 | Implemented candidate; executed payload không known |
| `PERMISSION_CHANGE` | chmod/chown/ACL | — | TBD | future catalog | Planned; không phải operation type hiện tại |
| `CONFIG_MODIFICATION` | persistent config mutation | — | FILE_WRITE + semantic target rules cần thiết | future derived behavior | Planned/derived; chưa implemented |
| `CREDENTIAL_ACCESS` | secret/key/token acquisition | — | ENV/FILE source + verified target semantics | future derived behavior | Planned/derived; chưa implemented |

IOC types không phải action. `OPERATION_REFERENCES_IOC` biểu diễn cùng source occurrence; nó không nâng operation candidate thành runtime behavior. MG2B `STATICALLY_SUPPORTED` nghĩa có static dependency path, còn `POSSIBLE_BUT_UNRESOLVED` giữ bất định. `RUNTIME_OBSERVED` chỉ được phép từ sandbox/monitoring tương lai.

VirusTotal report metadata cũng không phải action hay runtime behavior. RSA live run ngày 2026-11-14 chỉ thêm time-scoped `FOUND`/`NOT_FOUND` evidence cho IOC; HTTP error và privacy skip không tạo ThreatIntelReport. Không detection count nào được dùng để đổi operation/flow thành malicious label.

