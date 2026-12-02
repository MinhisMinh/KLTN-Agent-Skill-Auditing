"""Offline, read-only RSA unified research statistics builder and validator."""
from __future__ import annotations

import argparse, csv, hashlib, json, math, os, platform, shutil, statistics, time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

SCHEMA="rsa_unified_research_statistics_v1"; GRAPH_SCHEMA="rsa_research_evidence_graph_v1"
TREE="c0b9ce8e58e08a6eb97fbb0c85bf28bdd8184c0f4bcddd33e666ed3da40382b2"
VOLATILE={"created_at_utc","runtime_seconds","peak_rss_bytes","validated_at_utc"}

def sha(p:Path)->str:
 h=hashlib.sha256();
 with p.open("rb") as f:
  for b in iter(lambda:f.read(1<<20),b""): h.update(b)
 return h.hexdigest()
def js(p:Path): return json.loads(p.read_text(encoding="utf-8"))
def rows(p:Path): return pq.read_table(p).to_pylist()
def write_csv(p:Path,data:list[dict[str,Any]],fields:list[str]|None=None):
 fields=fields or (list(data[0]) if data else []); p.parent.mkdir(parents=True,exist_ok=True)
 with p.open("w",encoding="utf-8",newline="") as f:
  w=csv.DictWriter(f,fields); w.writeheader(); w.writerows(data)
def q(xs:list[float],p:float)->float|None:
 if not xs:return None
 ys=sorted(xs); x=(len(ys)-1)*p; lo=math.floor(x); hi=math.ceil(x)
 return ys[lo] if lo==hi else ys[lo]+(ys[hi]-ys[lo])*(x-lo)
def describe(name:str,xs:list[float],unit:str,level:str,source:str,missing:int=0)->dict[str,Any]:
 return {"metric":name,"unit":unit,"aggregation_level":level,"n":len(xs),"missing_count":missing,"zero_count":sum(x==0 for x in xs),"sum":sum(xs) if xs else None,"mean":statistics.fmean(xs) if xs else None,"median":statistics.median(xs) if xs else None,"min":min(xs) if xs else None,"max":max(xs) if xs else None,"std_population":statistics.pstdev(xs) if xs else None,"q1":q(xs,.25),"q3":q(xs,.75),"p90":q(xs,.9),"p95":q(xs,.95),"p99":q(xs,.99),"iqr":(q(xs,.75)-q(xs,.25)) if xs else None,"quantile_method":"linear; index=(n-1)*p","source":source}
def counts(data:list[dict[str,Any]],key:str,name:str)->list[dict[str,Any]]:
 c=Counter(str(r.get(key) if r.get(key) not in (None,"") else "MISSING") for r in data); n=sum(c.values())
 return [{name:k,"count":v,"denominator":n,"percentage":round(100*v/n,6) if n else None} for k,v in sorted(c.items())]

def build(args)->dict[str,Any]:
 out=args.output_dir
 if out.exists() and any(out.iterdir()): raise FileExistsError(f"immutable output exists: {out}")
 out.mkdir(parents=True); started=time.perf_counter()
 inv=js(args.inventory_dir/"inventory_manifest.json"); manifests=[inv,js(args.mg1_baseline_dir/"manifest.json"),js(args.mg1_extended_dir/"manifest.json"),js(args.mg2a_dir/"rsa_mg2a_manifest.json"),js(args.mg2b_dir/"rsa_mg2b_manifest.json")]
 fps=[m.get("dataset_tree_sha256") for m in manifests]
 if set(fps)!={TREE} or inv["skill_count"]!=100 or inv["file_count"]!=375: raise ValueError(f"incompatible RSA provenance: {fps}")
 files=rows(args.inventory_dir/"files.parquet"); mg1=rows(args.mg1_extended_dir/"ast_entities.parquet"); calls=rows(args.mg1_extended_dir/"callsites.parquet")
 cov=rows(args.mg1_extended_dir/"file_coverage.parquet"); ops=rows(args.mg2a_dir/"rsa_mg2a_operation_candidates.parquet"); flows=rows(args.mg2b_dir/"rsa_mg2b_flow_candidates.parquet"); fe=rows(args.mg2b_dir/"rsa_mg2b_flow_evidence.parquet")
 semdir=args.sem2_dir; sem_manifest=js(semdir/"manifest.json"); semval=js(semdir/"run_validation.json")
 if sem_manifest["benchmark"]["fingerprint"]!=TREE or semval["status"]!="valid": raise ValueError("SEM2 provenance/validation failure")
 docs={r["case_id"]:r for r in rows(semdir/"document_inventory.parquet")}; runs={r["case_id"]:r for r in rows(semdir/"extraction_runs.parquet")}; semclaims=rows(semdir/"semantic_claims.parquet")
 iocptr=js(args.ioc_pointer); iocdir=Path(iocptr["current"]["ioc_extraction"]["run_dir"]); iocs=rows(iocdir/"ioc_records.parquet")
 canon=args.canonical_dir; cman=js(canon/"graph_manifest.json"); cval=js(canon/"graph_validation.json")
 if cman["dataset"]["tree_sha256"]!=TREE or cval["status"]!="PASS": raise ValueError("canonical graph invalid")
 cn=rows(canon/"canonical_nodes.parquet"); ce=rows(canon/"canonical_edges.parquet")
 label=lambda r: "benign" if "/benign/" in r["dataset_relative_path"].replace("\\","/") else "malicious"
 root=args.rsa_root; bycase=defaultdict(list); file_out=[]
 covkey={(r["case_id"],r["relative_path"]):r for r in cov}; astc=Counter((r["case_id"],r["relative_path"]) for r in mg1); callc=Counter((r["case_id"],r["relative_path"]) for r in calls); opc=Counter((r["case_id"],r["relative_path"]) for r in ops); flowc=Counter((r["case_id"],r["relative_path"]) for r in flows); iocc=Counter((r["case_id"],r["relative_path"]) for r in iocs)
 for r in files:
  p=root/r["dataset_relative_path"]; b=p.read_bytes(); strict=True
  try:text=b.decode("utf-8")
  except UnicodeDecodeError: strict=False; text=b.decode("cp1252",errors="replace")
  lines=text.splitlines(); blank=sum(not x.strip() for x in lines); role=r["file_category"]; lc=len(lines)
  x={"case_id":r["case_id"],"relative_path":r["relative_path"],"label_descriptive_only":label(r),"extension":r["extension"] or "[none]","file_role":role,"bytes":len(b),"physical_lines":lc,"blank_lines":blank,"nonblank_lines":lc-blank,"utf8_status":"VALID" if strict else "INVALID_UTF8_FALLBACK_CP1252","ast_entity_count":astc[r["case_id"],r["relative_path"]],"callsite_count":callc[r["case_id"],r["relative_path"]],"operation_count":opc[r["case_id"],r["relative_path"]],"flow_count":flowc[r["case_id"],r["relative_path"]],"ioc_candidate_count":iocc[r["case_id"],r["relative_path"]],"parse_status":covkey[(r["case_id"],r["relative_path"])]["parse_status"]}
  file_out.append(x); bycase[r["case_id"]].append(x)
 claims_case=Counter(r["case_id"] for r in semclaims); facts_case=Counter();
 for name in ["argument_facts.parquet","binding_facts.parquet","target_facts.parquet","reference_facts.parquet"]:
  for r in rows(args.mg1_extended_dir/name): facts_case[r["case_id"]]+=1
 opcase=Counter(r["case_id"] for r in ops); flowcase=Counter(r["case_id"] for r in flows); supcase=Counter(r["case_id"] for r in flows if r["flow_status"]=="STATICALLY_SUPPORTED"); ioccase=Counter(r["case_id"] for r in iocs); astcase=Counter(r["case_id"] for r in mg1); callcase=Counter(r["case_id"] for r in calls); gn=Counter(r["case_id"] for r in cn); ge=Counter(r["case_id"] for r in ce)
 cases=[]; semdocs=[]
 for cid,fs in sorted(bycase.items()):
  skill=next(x for x in fs if x["relative_path"]=="SKILL.md"); d=docs[cid]; rr=runs[cid]
  semdocs.append({"case_id":cid,"label_descriptive_only":fs[0]["label_descriptive_only"],"document_sha256":d["document_sha256"],"bytes":d["size_bytes"],"characters":d["character_count"],"physical_lines":d["line_count"],"estimated_token_proxy":d["estimated_tokens"],"token_measurement_status":"ESTIMATED_TOKEN_PROXY_CEIL_CHARACTERS_DIV_4","segment_count":d["segment_count"],"load_status":d["load_status"],"claim_count":claims_case[cid],"prompt_tokens_model_reported":rr["prompt_tokens"],"completion_tokens_model_reported":rr["completion_tokens"],"latency_ms":rr["latency_ms"],"attempt_count":rr["attempt_count"],"extraction_status":rr["status"]})
  source=[x for x in fs if x["extension"] in {".py",".js",".ts",".sh",".bash"}]
  cases.append({"case_id":cid,"label_descriptive_only":fs[0]["label_descriptive_only"],"file_count":len(fs),"total_bytes":sum(x["bytes"] for x in fs),"total_physical_lines":sum(x["physical_lines"] for x in fs),"source_code_files":len(source),"source_code_lines":sum(x["physical_lines"] for x in source),"skill_md_lines":skill["physical_lines"],"skill_md_tokens":d["estimated_tokens"],"skill_md_token_status":"ESTIMATED_TOKEN_PROXY","semantic_claim_count":claims_case[cid],"semantic_status":rr["status"],"ioc_candidate_count":ioccase[cid],"ioc_status":"STATIC_OBSERVABLE_CANDIDATE","ast_entity_count":astcase[cid],"callsite_count":callcase[cid],"structural_fact_count":facts_case[cid],"mg2a_operation_count":opcase[cid],"mg2a_resolution_summary":json.dumps(Counter(r["analysis_status"] for r in ops if r["case_id"]==cid),sort_keys=True),"mg2b_flow_count":flowcase[cid],"mg2b_supported_flow_count":supcase[cid],"graph_node_count":gn[cid],"graph_edge_count":ge[cid],"coverage_status":"AVAILABLE","limitations_summary":"STATIC_ONLY;NO_RUNTIME_CONFIRMATION;TOKEN_PROXY_NOT_MODEL_TOKEN"})
 write_csv(out/"cases_all.csv",cases); write_csv(out/"files_all.csv",file_out); write_csv(out/"semantic_document_inventory.csv",semdocs)
 write_csv(out/"extension_distribution.csv",counts(file_out,"extension","extension")); write_csv(out/"file_role_distribution.csv",counts(file_out,"file_role","file_role")); write_csv(out/"ast_language_distribution.csv",counts(mg1,"language_id","language")); write_csv(out/"ast_entity_kind_distribution.csv",counts(mg1,"normalized_kind","normalized_kind")); write_csv(out/"operation_type_distribution.csv",counts(ops,"operation_type","operation_type")); write_csv(out/"operation_resolution_distribution.csv",counts(ops,"analysis_status","analysis_status")); write_csv(out/"operation_rule_distribution.csv",counts(ops,"catalog_rule_id","catalog_rule_id")); write_csv(out/"flow_kind_distribution.csv",counts(flows,"flow_kind","flow_kind")); write_csv(out/"flow_resolution_distribution.csv",counts(flows,"flow_status","flow_status")); write_csv(out/"ioc_type_distribution.csv",counts(iocs,"ioc_type","ioc_type")); write_csv(out/"ioc_source_distribution.csv",counts(iocs,"source_kind","source_kind")); write_csv(out/"semantic_claim_distribution.csv",counts(semclaims,"claim_category","claim_category"))
 bias=Counter((r["label_descriptive_only"],r["extension"]) for r in file_out); bias_rows=[{"feature_type":"extension","label_descriptive_only":a,"feature_value":b,"count":v,"interpretation":"DESCRIPTIVE_ONLY_NOT_EVIDENCE"} for (a,b),v in sorted(bias.items())]
 for lab in ["benign","malicious"]: bias_rows.append({"feature_type":"filename_presence","label_descriptive_only":lab,"feature_value":"_meta.json","count":sum(r["label_descriptive_only"]==lab and r["relative_path"]=="_meta.json" for r in file_out),"interpretation":"DESCRIPTIVE_ONLY_NOT_EVIDENCE"})
 write_csv(out/"dataset_bias_statistics.csv",bias_rows)
 write_csv(out/"ast_parser_coverage.csv",counts(cov,"parse_status","parse_status"))
 fact_rows=[]
 for family,name in [("argument","argument_facts.parquet"),("binding","binding_facts.parquet"),("target","target_facts.parquet"),("reference","reference_facts.parquet")]: fact_rows.append({"fact_family":family,"count":len(rows(args.mg1_extended_dir/name))})
 write_csv(out/"ast_fact_distribution.csv",fact_rows); write_csv(out/"ast_complexity_statistics.csv",[describe("ast_entities_per_file",[x["ast_entity_count"] for x in file_out],"entities","file","MG1"),describe("callsites_per_file",[x["callsite_count"] for x in file_out],"callsites","file","MG1")])
 unc=Counter(u for r in ops for u in r["uncertainty_flags"]); write_csv(out/"operation_uncertainty_distribution.csv",[{"uncertainty_flag":k,"count":v,"denominator_operations":len(ops)} for k,v in sorted(unc.items())])
 pair=Counter((r["source_operation_type"],r["sink_operation_type"]) for r in flows); write_csv(out/"flow_pair_distribution.csv",[{"source_operation_type":a,"sink_operation_type":b,"count":n} for (a,b),n in sorted(pair.items())])
 write_csv(out/"flow_evidence_statistics.csv",[describe("evidence_rows_per_flow",list(Counter(r["flow_id"] for r in fe).values()),"rows","flow","MG2B")])
 tokdist=[]
 for group in ["ALL","benign","malicious"]:
  vals=[x["estimated_token_proxy"] for x in semdocs if group=="ALL" or x["label_descriptive_only"]==group]; d=describe("estimated_document_token_proxy",vals,"proxy tokens","document",f"SEM2; group={group}"); d["group"]=group; tokdist.append(d)
 write_csv(out/"semantic_token_distribution.csv",tokdist)
 stats=[describe("files_per_skill",[x["file_count"] for x in cases],"files","case","inventory"),describe("bytes_per_file",[x["bytes"] for x in file_out],"bytes","file","source bytes"),describe("physical_lines_per_file",[x["physical_lines"] for x in file_out],"lines","file","decoded source"),describe("estimated_document_token_proxy",[x["estimated_token_proxy"] for x in semdocs],"proxy tokens","document","SEM2 ceil(characters/4)"),describe("claims_per_case",[x["semantic_claim_count"] for x in cases],"claims","case","SEM2"),describe("operations_per_case",[x["mg2a_operation_count"] for x in cases],"operations","case","MG2A"),describe("flows_per_case",[x["mg2b_flow_count"] for x in cases],"flows","case","MG2B")]
 write_csv(out/"dataset_distribution_statistics.csv",stats); write_csv(out/"semantic_token_statistics.csv",[stats[3]])
 runtime=[{"stage":"inventory","runtime_seconds":None,"peak_memory_bytes":None,"status":"NOT_EVALUATED","source":"historical manifest has no inventory runtime"},{"stage":"SEM2 inference","runtime_seconds":sum(x["latency_ms"] for x in semdocs)/1000,"peak_memory_bytes":None,"status":"OBSERVED_SUM_OF_PER_CASE_LATENCY_NOT_WALL_TIME","source":"extraction_runs.parquet"},{"stage":"MG1 baseline","runtime_seconds":manifests[1]["runtime_seconds"],"peak_memory_bytes":manifests[1]["peak_memory_bytes"],"status":"OBSERVED_HISTORICAL_RUN","source":"manifest"},{"stage":"MG1 extended","runtime_seconds":manifests[2]["runtime_seconds"],"peak_memory_bytes":manifests[2]["peak_memory_bytes"],"status":"OBSERVED_HISTORICAL_RUN","source":"manifest"},{"stage":"MG2A","runtime_seconds":manifests[3]["runtime_seconds"],"peak_memory_bytes":manifests[3]["peak_memory_bytes"],"status":"OBSERVED_HISTORICAL_RUN","source":"manifest"},{"stage":"MG2B","runtime_seconds":manifests[4]["runtime_seconds"],"peak_memory_bytes":manifests[4]["peak_memory_bytes"],"status":"OBSERVED_HISTORICAL_RUN","source":"manifest"},{"stage":"canonical graph","runtime_seconds":cman["runtime"]["seconds"],"peak_memory_bytes":None,"status":"OBSERVED_HISTORICAL_RUN","source":"canonical manifest"}]
 write_csv(out/"stage_runtime_metrics.csv",runtime); write_csv(out/"semantic_runtime_metrics.csv",[{"model_id":sem_manifest["model"]["model_id"],"cases":100,"succeeded":sum(x["extraction_status"]=="SUCCEEDED" for x in semdocs),"attempts":sum(x["attempt_count"] for x in semdocs),"prompt_tokens_model_reported":sum(x["prompt_tokens_model_reported"] for x in semdocs),"completion_tokens_model_reported":sum(x["completion_tokens_model_reported"] for x in semdocs),"latency_ms_sum_not_wall_time":sum(x["latency_ms"] for x in semdocs)}])
 joins=Counter(r["edge_type"] for r in ce); write_csv(out/"graph_join_statistics.csv",[{"edge_type":k,"count":v} for k,v in sorted(joins.items())]); write_csv(out/"graph_node_distribution.csv",counts(cn,"node_type","node_type")); write_csv(out/"graph_edge_distribution.csv",counts(ce,"edge_type","edge_type"))
 write_csv(out/"cross_modal_alignment.csv",[{"relation":k,"count":joins[k],"status":"OBSERVED_CANDIDATE_NOT_VERDICT"} for k in ["CLAIM_OPERATION_CANDIDATE_LINK","CLAIM_FLOW_CANDIDATE_LINK","IOC_LINKED_TO_OPERATION","IOC_LINKED_TO_FLOW","THREAT_INTEL_ENRICHES_IOC"]])
 write_csv(out/"ioc_alignment_statistics.csv",[{"metric":"occurrences","value":len(iocs)},{"metric":"linked_to_ast","value":sum(bool(r["ast_entity_id"]) for r in iocs)},{"metric":"linked_to_operation","value":sum(bool(r["operation_id"]) for r in iocs)},{"metric":"linked_to_flow","value":sum(bool(r["flow_id"]) for r in iocs)},{"metric":"dynamic_or_unresolved","value":sum(r["resolution_status"] not in {"STATIC_RESOLVED","STATICALLY_RESOLVED"} for r in iocs)}])
 parent={x["node_id"]:x["node_id"] for x in cn}
 def find(x):
  while parent[x]!=x: parent[x]=parent[parent[x]]; x=parent[x]
  return x
 def union(a,b):
  a,b=find(a),find(b)
  if a!=b: parent[b]=a
 for x in ce: union(x["source_node_id"],x["target_node_id"])
 comps=Counter(find(x) for x in parent); write_csv(out/"graph_component_statistics.csv",[describe("weak_component_size",list(comps.values()),"nodes","component","research graph")])
 shutil.copy2(canon/"canonical_nodes.parquet",out/"graph_nodes.parquet"); shutil.copy2(canon/"canonical_edges.parquet",out/"graph_edges.parquet")
 shutil.copy2(iocdir/"ioc_records.parquet",out/"ioc_candidates.parquet")
 missing=[{"metric":"exact_Qwen2.5-32B_document_tokens","status":"NOT EVALUATED","reason":"no local tokenizer artifact/revision available; proxy retained separately"},{"metric":"semantic_context_window_ratio","status":"NOT EVALUATED","reason":"served model context limit not recorded"},{"metric":"precision_recall_f1","status":"NOT EVALUATED","reason":"no independent complete annotations"},{"metric":"IOC correctness","status":"NOT EVALUATED","reason":"no human-reviewed IOC ground truth"},{"metric":"peak memory for historical stages","status":"NOT EVALUATED","reason":"manifests record null"},{"metric":"true end-to-end pipeline wall time","status":"NOT EVALUATED","reason":"stages are separate historical runs"}]; write_csv(out/"missing_metrics_register.csv",missing)
 review=sorted(cases,key=lambda x:(x["ast_entity_count"]+x["mg2a_operation_count"]+x["mg2b_flow_count"]),reverse=True); write_csv(out/"review_queue.csv",[{"priority_rank":i+1,"case_id":x["case_id"],"reason":"HIGH_STATIC_EVIDENCE_VOLUME_NOT_RISK","ast_entities":x["ast_entity_count"],"operations":x["mg2a_operation_count"],"flows":x["mg2b_flow_count"]} for i,x in enumerate(review)])
 write_csv(out/"human_annotation_template.csv",[{"case_id":x["case_id"],"reviewer_id":"","semantic_claim_correctness":"","operation_correctness":"","flow_correctness":"","ioc_correctness":"","notes":""} for x in cases])
 (out/"case_reports").mkdir();
 for x in cases:(out/"case_reports"/f"{x['case_id']}.md").write_text(f"# {x['case_id']}\n\nStatus: OBSERVED static evidence; not a risk verdict.\n\n- Files: {x['file_count']}\n- Semantic claims: {x['semantic_claim_count']}\n- IOC candidates: {x['ioc_candidate_count']}\n- AST entities: {x['ast_entity_count']}\n- Operations: {x['mg2a_operation_count']}\n- Flows: {x['mg2b_flow_count']} ({x['mg2b_supported_flow_count']} statically supported)\n- Graph: {x['graph_node_count']} nodes, {x['graph_edge_count']} edges\n",encoding="utf-8")
 overview=[{"metric":"skills","value":100,"unit":"cases","status":"VERIFIED"},{"metric":"files","value":375,"unit":"files","status":"VERIFIED"},{"metric":"physical_lines_all_files","value":sum(x["physical_lines"] for x in file_out),"unit":"lines","status":"OBSERVED"},{"metric":"physical_code_file_lines","value":sum(x["physical_lines"] for x in file_out if x["extension"] in {".py",".js",".ts",".sh",".bash"}),"unit":"lines","status":"OBSERVED"},{"metric":"semantic_claims","value":len(semclaims),"unit":"claims","status":"OBSERVED"},{"metric":"ioc_candidates","value":len(iocs),"unit":"occurrences","status":"OBSERVED"},{"metric":"ast_entities","value":len(mg1),"unit":"entities","status":"OBSERVED"},{"metric":"operations","value":len(ops),"unit":"candidates","status":"OBSERVED"},{"metric":"flows","value":len(flows),"unit":"candidates","status":"OBSERVED"}]; write_csv(out/"dataset_overview.csv",overview)
 graph_manifest={"schema_version":GRAPH_SCHEMA,"materialization":"canonical graph reused without label join","source":str(canon),"source_manifest_sha256":sha(canon/"graph_manifest.json"),"node_count":len(cn),"edge_count":len(ce),"label_isolation":True}; (out/"graph_manifest.json").write_text(json.dumps(graph_manifest,indent=2,sort_keys=True)+"\n",encoding="utf-8")
 report=f"""# Báo cáo nghiên cứu thống kê RSA Full V1\n\n## Phạm vi\n\nVERIFIED: 100 skills, 375 files, fingerprint `{TREE}`. OBSERVED static evidence is not runtime behavior or maliciousness.\n\n## Kết quả chính\n\n- Tổng physical lines (mọi loại file): {sum(x['physical_lines'] for x in file_out):,}; physical lines trong executable-language files: {sum(x['physical_lines'] for x in file_out if x['extension'] in {'.py','.js','.ts','.sh','.bash'}):,}.\n- SEM2: {len(semclaims)} claims; {sum(x['extraction_status']=='SUCCEEDED' for x in semdocs)}/100 cases succeeded; model `{sem_manifest['model']['model_id']}`.\n- Token tài liệu chính xác: NOT EVALUATED. `estimated_token_proxy=ceil(characters/4)` được báo riêng, không phải model token. API usage: {sum(x['prompt_tokens_model_reported'] for x in semdocs):,} prompt + {sum(x['completion_tokens_model_reported'] for x in semdocs):,} completion tokens.\n- IOC: {len(iocs)} STATIC_OBSERVABLE_CANDIDATE occurrences; không gọi threat intelligence trong task này.\n- MG1/MG2: {len(mg1):,} AST entities, {len(calls):,} callsites, {sum(facts_case.values()):,} structural facts, {len(ops):,} operations, {len(flows):,} flows, {len(fe):,} evidence rows.\n- Graph: {len(cn):,} nodes, {len(ce):,} edges; canonical independent validator PASS.\n\n## Trả lời RQ\n\nRQ1–RQ8 được đo trong các bảng CSV và graph tables. RQ9 chỉ có historical per-stage timing và model-reported usage; không có end-to-end wall time hợp lệ. RQ10: integrity/coverage/provenance được hỗ trợ; accuracy và runtime behavior chưa được đánh giá. RQ11: label/file/template shortcuts phải được kiểm soát, không dùng làm evidence. RQ12: source-grounded claims, AST, operations, flows và upstream IOC links sẵn sàng cho risk-hypothesis generation, chưa sẵn sàng cho verdict.\n\n## Giới hạn\n\nKhông có exact local tokenizer, human-complete annotations, dynamic execution, confirmed exfiltration, detector precision/recall/F1, hay historical peak RSS.\n"""
 for name in ["README.md","executive_summary.md","full_research_report.md","scientific_limitations.md"]:(out/name).write_text(report,encoding="utf-8")
 (out/"research_methodology_comparison.md").write_text("# So sánh phương pháp\n\nRSA và HarmfulSkillBench được dùng làm khuôn mẫu báo cáo dataset, stratification, uncertainty và evaluation transparency. Không nhập score của paper vào kết quả KLTN. TPR/FPR/accuracy, runtime trace, model comparison và ablation outcome hiện NOT EVALUATED. Local PDFs có sẵn; arXiv pages không truy xuất được trong phiên này.\n",encoding="utf-8")
 (out/"experiment_reproducibility.md").write_text("# Tái lập\n\nChạy CLI với cùng immutable inputs vào hai output directories sạch; so `deterministic_artifacts` trong manifest. Runtime fields được loại khỏi deterministic comparison policy.\n",encoding="utf-8")
 runtime_new=time.perf_counter()-started
 names=sorted(str(p.relative_to(out)).replace("\\","/") for p in out.rglob("*") if p.is_file() and p.name not in {"summary_manifest.json","summary_validation.json","graph_validation.json"})
 manifest={"schema_version":SCHEMA,"created_at_utc":datetime.now(timezone.utc).isoformat(),"dataset_tree_sha256":TREE,"case_count":len(cases),"file_count":len(file_out),"runtime_seconds":runtime_new,"environment":{"python":platform.python_version(),"os":platform.platform(),"pyarrow":pa.__version__},"token_policy":{"document_tokens":"ESTIMATED_TOKEN_PROXY_CEIL_CHARACTERS_DIV_4","exact_model_tokenizer":"NOT_EVALUATED","api_usage":"MODEL_REPORTED"},"inputs":{"inventory_manifest_sha256":sha(args.inventory_dir/"inventory_manifest.json"),"sem2_manifest_sha256":sha(semdir/"manifest.json"),"canonical_manifest_sha256":sha(canon/"graph_manifest.json")},"deterministic_artifacts":{n:sha(out/n) for n in names},"runtime_artifacts":["summary_manifest.json","summary_validation.json"]}; (out/"summary_manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n",encoding="utf-8")
 validation=validate(out); return {"manifest":manifest,"validation":validation}

def validate(out:Path)->dict[str,Any]:
 errors=[]; m=js(out/"summary_manifest.json"); cases=list(csv.DictReader((out/"cases_all.csv").open(encoding="utf-8"))); files=list(csv.DictReader((out/"files_all.csv").open(encoding="utf-8"))); n=rows(out/"graph_nodes.parquet"); e=rows(out/"graph_edges.parquet"); ids={x["node_id"] for x in n}; node_case={x["node_id"]:x["case_id"] for x in n}
 checks={"case_rows":len(cases),"unique_cases":len({x["case_id"] for x in cases}),"file_rows":len(files),"unique_files":len({(x["case_id"],x["relative_path"]) for x in files}),"duplicate_node_ids":len(n)-len(ids),"duplicate_edge_ids":len(e)-len({x["edge_id"] for x in e}),"orphan_edges":sum(x["source_node_id"] not in ids or x["target_node_id"] not in ids for x in e),"cross_case_edges":sum(node_case.get(x["source_node_id"])!=x["case_id"] or node_case.get(x["target_node_id"])!=x["case_id"] for x in e),"forbidden_behavior_edges":sum(x["edge_type"] in {"EXECUTED","EXFILTRATED","COMPROMISED","MALICIOUS_BEHAVIOR","RISK_EDGE"} for x in e)}
 if checks["case_rows"]!=100 or checks["unique_cases"]!=100 or checks["file_rows"]!=375 or any(checks[k] for k in ["duplicate_node_ids","duplicate_edge_ids","orphan_edges","cross_case_edges","forbidden_behavior_edges"]):errors.append("integrity checks failed")
 for name,h in m["deterministic_artifacts"].items():
  if sha(out/name)!=h:errors.append(f"hash mismatch {name}")
 v={"schema_version":SCHEMA,"status":"PASS" if not errors else "FAIL","validated_at_utc":datetime.now(timezone.utc).isoformat(),"checks":checks,"errors":errors,"accuracy_scope":"NOT EVALUATED — no independent complete ground truth"}; (out/"summary_validation.json").write_text(json.dumps(v,indent=2,sort_keys=True)+"\n",encoding="utf-8"); shutil.copy2(out/"summary_validation.json",out/"graph_validation.json"); return v

def parser():
 p=argparse.ArgumentParser(); p.add_argument("--rsa-root",type=Path,required=True); p.add_argument("--inventory-dir",type=Path,required=True); p.add_argument("--mg1-baseline-dir",type=Path,required=True); p.add_argument("--mg1-extended-dir",type=Path,required=True); p.add_argument("--mg2a-dir",type=Path,required=True); p.add_argument("--mg2b-dir",type=Path,required=True); p.add_argument("--sem2-dir",type=Path,required=True); p.add_argument("--ioc-pointer",type=Path,required=True); p.add_argument("--canonical-dir",type=Path,required=True); p.add_argument("--output-dir",type=Path,required=True); p.add_argument("--validate-only",action="store_true"); return p
def main(argv=None):
 a=parser().parse_args(argv); result=validate(a.output_dir) if a.validate_only else build(a); print(json.dumps(result,indent=2,sort_keys=True)); return 0 if result.get("status",result.get("validation",{}).get("status"))=="PASS" else 1
if __name__=="__main__": raise SystemExit(main())
