#!/usr/bin/env python3
"""Transfer deployed source-edit labels to separately measured native references.

Old binary IDs and physical-removal statuses are never transferred. A source
label requires actual compiled-source identity and a unique source definition.
"""
import argparse,collections,csv,gzip,hashlib,json,posixpath
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]/'data/paper'
def load(p):
 p=Path(p)
 with (gzip.open(p,'rt') if p.suffix=='.gz' else p.open()) as f:return json.load(f)
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def checked(record):
 p=Path(record['path'])
 if sha(p)!=record['sha256']:raise ValueError('artifact checksum mismatch: '+str(p))
 return load(p)
def norm(p):return posixpath.normpath(p)
def relative(p):
 p=norm(p)
 return p[5:] if p.startswith('/src/') else p

def linkage(f):
 if f.get('linkage_name'):return f['linkage_name']
 value=f.get('pgo_name') or ''
 # LLVM profile keys qualify file-local functions; this qualification is not
 # part of their ELF linkage name. File identity remains separately required.
 return value.rsplit(':',1)[-1] if ':' in value and '::' not in value else value

def owner_key(f):return (relative(f.get('source_relative_file') or f['file']),int(f['start']),int(f['end']),linkage(f))

def resolve_source(file,catalog_sha,checksum_rows,capture_bindings):
 """Pure policy: MD5 first; capture fallback only for absent, consistent MD5."""
 if not catalog_sha:return {'status':'unknown','reason':'missing_old_catalog_source_hash'}
 if not checksum_rows:return {'status':'unknown','reason':'missing_linked_dwarf_file_membership'}
 checksums={r.get('compiled_md5') for r in checksum_rows}
 nonempty=checksums-{None,''}
 if len(nonempty)>1:return {'status':'unknown','reason':'conflicting_compiled_file_checksums'}
 if nonempty and (None in checksums or '' in checksums):
  return {'status':'unknown','reason':'mixed_cu_checksum_availability'}
 captures={r['sha256'] for r in capture_bindings}
 if len(captures)>1:return {'status':'unknown','reason':'conflicting_actual_source_captures'}
 if nonempty:
  wanted=next(iter(nonempty))
  matching=[c for r in checksum_rows for c in r.get('source_candidates',[]) if c['sha256']==catalog_sha and c['md5']==wanted]
  if not matching:return {'status':'unknown','reason':'compiled_source_differs_from_old_catalog'}
  if captures and captures!={catalog_sha}:return {'status':'unknown','reason':'actual_capture_contradicts_catalog_binding'}
  c=matching[0]
  return {'status':'bound','method':'compiled_dwarf_md5_and_old_catalog_sha256','source_path':c['path'],'source_sha256':catalog_sha,'compiled_md5':wanted}
 if not capture_bindings:return {'status':'unknown','reason':'missing_bound_actual_source_capture'}
 if captures!={catalog_sha}:return {'status':'unknown','reason':'captured_source_differs_from_old_catalog'}
 c=capture_bindings[0]
 return {'status':'bound','method':'actual_capture_and_old_catalog_sha256_md5_absent','source_path':c['source_path'],'source_sha256':catalog_sha,'capture_source_kind':c.get('source_kind')}

def index_functions(functions):
 by_name=collections.defaultdict(list);by_file=collections.defaultdict(list)
 for f in functions:
  file=relative(f.get('source_relative_file') or f['file']);by_name[(file,linkage(f))].append(f);by_file[file].append(f)
 return {'by_name':by_name,'by_file':by_file}

def unique_owner(row):
 aliases=row.get('symbol_aliases',[])
 if row.get('physical_owner_ambiguous',True) or len(aliases)!=1 or not row.get('linkage_name'):return False
 owner=aliases[0]
 if owner.get('linkage_name')!=row['linkage_name']:return False
 try:pc=int(row['pc'],16);start=int(owner['address'],16);size=owner['size']
 except (KeyError,ValueError,TypeError):return False
 return type(size) is int and size>0 and start<=pc<start+size

def classify_owner(row,catalog_functions,edited_functions,source_proof,complete,harness_files):
 """Return any/final source-owner labels; never make partial negatives."""
 result={'any_class':'unknown','final_class':'unknown','reason':'unverified_pc_mapping','matching_function_ids':[],'any_deployed_trials':[],'final_trials':[]}
 if row.get('status')!='verified':return result
 if not unique_owner(row):
  result['reason']='ambiguous_or_missing_physical_elf_owner';return result
 file=relative(row.get('source_relative_file') or row.get('file') or '')
 if row.get('file') and row.get('source_relative_file') and relative(row['file'])!=relative(row['source_relative_file']):result['reason']='conflicting_source_path_fields';return result
 line=row.get('line')
 if not file or type(line) is not int or line<=0:result['reason']='missing_source_location';return result
 if source_proof.get('status')!='bound':result['reason']=source_proof.get('reason','source_identity_unknown');return result
 pool=catalog_functions['by_name'].get((file,row['linkage_name']),[]) if isinstance(catalog_functions,dict) else catalog_functions
 candidates=[f for f in pool if relative(f.get('source_relative_file') or f['file'])==file and int(f['start'])<=line<=int(f['end']) and linkage(f)==row['linkage_name']]
 canonical={owner_key(f):f for f in candidates}
 if len(canonical)!=1:
  result['reason']='catalog_name_or_range_mismatch' if not canonical else 'ambiguous_old_source_definition';return result
 key,owner=next(iter(canonical.items()));result['source_definition']={'file':key[0],'start':key[1],'end':key[2],'linkage_name':key[3]}
 if file in harness_files:
  result.update(any_class='excluded_harness',final_class='excluded_harness',reason='configured_harness_source');return result
 edit_pool=edited_functions['by_file'].get(file,[]) if isinstance(edited_functions,dict) else edited_functions
 matches=[f for f in edit_pool if owner_key(f)==key]
 # A source/function spelling known in the edit inventory at a different range
 # is conflicting evidence, rather than a safe negative result.
 conflicts=[f for f in edit_pool if owner_key(f)!=key and ((relative(f['source_relative_file'])==file and linkage(f)==row['linkage_name']) or (relative(f['source_relative_file'])==file and int(f['start'])<=line<=int(f['end'])))]
 if conflicts and not matches:result['reason']='deployed_owner_name_or_range_mismatch';return result
 result['matching_function_ids']=sorted({f['function_id'] for f in matches})
 result['any_deployed_trials']=sorted({t for f in matches for t in f.get('any_deployed_trials',[])})
 result['final_trials']=sorted({t for f in matches for t in f.get('final_trials',[])})
 for definition,trials in [('any','any_deployed_trials'),('final','final_trials')]:
  result[definition+'_class']='edited' if result[trials] else ('unchanged' if complete else 'unknown')
 for definition in ['any','final']:result[definition+'_reason']='source_definition_transferred' if result[definition+'_class']!='unknown' else 'incomplete_deployed_edit_inventory'
 result['reason']=result['any_reason']
 return result

def validate_capture_bindings(raw,bindings,source_root,build_dir):
 """Require every derived source binding to exist in the actual capture."""
 inputs={norm('/src/'+r['path']):r for r in raw['input_entries']}
 retained={norm('/src/'+r['path']):r for r in raw['retained_changed_generated_sources']}
 for b in bindings:
  file=norm(b['file']);digest=b['sha256'];kind=b['source_kind']
  if kind=='unchanged_archived_regular_file':
   r=inputs.get(file)
   if not r or r['status']!='unchanged' or r['original_sha256']!=digest or r['postbuild_sha256']!=digest:raise ValueError('binding not established by actual unchanged input capture')
   expected=Path(source_root)/relative(file)
  elif kind in ['modified','generated_or_image_dependency']:
   r=retained.get(file)
   if not r or r['sha256']!=digest or r['status']!=kind:raise ValueError('binding not established by actual retained build source')
   if not r['retained_path'].startswith('/evidence/'):raise ValueError('unsupported retained source location')
   expected=Path(build_dir)/r['retained_path'][len('/evidence/'):]
   if kind=='modified':
    before=inputs.get(file)
    if not before or before['postbuild_sha256']!=digest:raise ValueError('modified source capture disagrees')
  else:raise ValueError('unsupported derived source binding kind')
  if Path(b['source_path']).resolve()!=expected.resolve():raise ValueError('capture binding redirects to another source file')
 return bindings

def inferred_harness_files(mapping_rows):
 return {relative(f['file']) for r in mapping_rows for f in r.get('inline_frames',[]) if f.get('file') and f.get('function','').split('(')[0] in {'LLVMFuzzerTestOneInput','LLVMFuzzerInitialize'}}

class Binder:
 def __init__(self,benchmark,new_sha,source_index,capture_index,files_path):
  self.new_sha=new_sha;self.cache={};self.verified_paths={};self.checks=collections.defaultdict(list);self.capture=collections.defaultdict(list);self.inputs={};self.capture_method=None;self.capture_metadata_sha=None
  if source_index['benchmark']!=benchmark:raise ValueError('source report belongs to another benchmark')
  if source_index['new_binary_sha256']!=new_sha:raise ValueError('source report belongs to another reference binary')
  if source_index['catalog_files_sha256']!=sha(files_path):raise ValueError('old source catalog fingerprint changed')
  self.catalog={norm(r['mapping_path']):r['sha256'] for r in csv.DictReader(Path(files_path).open(),delimiter='\t')}
  for r in source_index['rows']:self.checks[norm(r['file'])].append(r)
  if capture_index:
   if capture_index['benchmark']!=benchmark:raise ValueError('capture belongs to another benchmark')
   if capture_index['frozen_binary_sha256']!=new_sha:raise ValueError('capture cannot relabel an old/different binary SHA')
   method=capture_index['proof_method']
   if method=='bit_identical_verification_build_capture' and capture_index.get('verification_binary_sha256')!=new_sha:raise ValueError('verification binary was not bit-identical')
   if method not in ['bit_identical_verification_build_capture','direct_published_build_capture']:raise ValueError('unsupported capture binding')
   raw_capture=checked(capture_index['capture'])
   helper=Path(capture_index['build_helper']['path'])
   if sha(helper)!=capture_index['build_helper']['sha256']:raise ValueError('capture helper changed')
   cap_path=Path(capture_index['capture']['path']);meta_path=cap_path.parent/'build_metadata.json';meta=load(meta_path)
   if meta.get('image_id')!=source_index['image_id']:raise ValueError('capture image context differs from reference')
   if meta.get('binary_sha256')!=new_sha or meta.get('postbuild_source_capture_sha256')!=capture_index['capture']['sha256']:raise ValueError('capture not bound by actual build metadata')
   actual_binary=cap_path.parent/'bin'/Path(source_index['binary_path']).name
   if sha(actual_binary)!=new_sha:raise ValueError('capture build executable differs from frozen reference')
   if method=='direct_published_build_capture' and actual_binary.resolve()!=Path(source_index['binary_path']).resolve():raise ValueError('claimed direct capture belongs to another build')
   validate_capture_bindings(raw_capture,capture_index['source_bindings'],source_index['original_source_root'],cap_path.parent)
   self.inputs[str(meta_path)]=sha(meta_path);self.capture_method=method;self.capture_metadata_sha=sha(meta_path)
   self.inputs[str(cap_path)]=capture_index['capture']['sha256'];self.inputs[str(helper)]=capture_index['build_helper']['sha256']
   for r in capture_index['source_bindings']:self.capture[norm(r['file'])].append(r)
 def verify_bytes(self,record,md5=False):
  path=Path(record['path'] if 'path' in record else record['source_path']);expected=record['sha256'];key=(str(path),expected)
  if key not in self.verified_paths:
   data=path.read_bytes()
   if hashlib.sha256(data).hexdigest()!=expected:raise ValueError('retained source bytes changed: '+str(path))
   self.verified_paths[key]=hashlib.md5(data).hexdigest()
  if md5 and self.verified_paths[key]!=record['md5']:raise ValueError('candidate source MD5 record is incorrect')
 def bind(self,file):
  file=norm(file)
  if file in self.cache:return self.cache[file]
  for r in self.checks[file]:
   for c in r.get('source_candidates',[]):self.verify_bytes(c,True)
  for c in self.capture[file]:self.verify_bytes(c)
  proof=resolve_source(file,self.catalog.get(file),self.checks[file],self.capture[file])
  if proof['status']=='bound':
   proof['new_reference_binary_sha256']=self.new_sha
   if proof['method'].startswith('actual_capture'):proof.update(capture_proof_method=self.capture_method,capture_build_metadata_sha256=self.capture_metadata_sha)
  self.cache[file]=proof;return proof

def read_set(record):
 values=checked(record)
 if any(type(v) is not int or v<0 for v in values) or values!=sorted(set(values)) or len(values)!=record['count']:raise ValueError('invalid observed-ID set')
 return set(values)

def analyze(index_path,summary_path,manifest_path,output,source_index_path,capture_index_path,allow_partial=False):
 index,summary,manifest=load(index_path),load(summary_path),load(manifest_path)
 if index.get('measurement_namespace')!='native_pc_table_reference' or summary.get('measurement_namespace')!='native_pc_table_reference' or index['summary_sha256']!=sha(summary_path):raise ValueError('wrong/mixed measurement namespace')
 if index['plan_sha256']!=summary['plan_sha256']:raise ValueError('mapping/summary replay plans differ')
 names=[r['benchmark'] for r in summary['benchmarks']]
 if len(set(names))!=len(names) or set(names)!={r['benchmark'] for r in index['benchmarks']}:raise ValueError('mapping index and summary benchmark sets differ')
 if not allow_partial and len(names)!=22:raise ValueError('final source-overlap report requires all22 references; use --allow-partial for pilot')
 selection=ROOT/'fuzzbench_completed_runs.json'
 if manifest['selection_sha256']!=sha(selection):raise ValueError('deployed source inventory belongs to another campaign selection')
 source_index=load(source_index_path);capture_index=load(capture_index_path);source_rows={r['benchmark']:r for r in source_index['rows']};capture_rows={r['benchmark']:r for r in capture_index['rows']};fold_bench={r['benchmark']:r for r in manifest['benchmarks']};source_inv={r['benchmark']:r for r in load(ROOT/'pc_table_replay/source_inventory.json')['rows']};folds=collections.defaultdict(list)
 for f in manifest['functions']:folds[f['benchmark']].append(f)
 totals=[];details=[];inputs={str(p):sha(p) for p in [index_path,summary_path,manifest_path,source_index_path,capture_index_path,selection,ROOT/'pc_table_replay/source_inventory.json']};mapping_docs={r['benchmark']:r for r in index['benchmarks']}
 for bench in summary['benchmarks']:
  name=bench['benchmark'];mapping=checked(mapping_docs[name]);new_sha=bench['baseline_binary_sha256']
  if sha(mapping['binary_path'])!=new_sha:raise ValueError('frozen new-reference executable changed')
  if mapping.get('measurement_namespace')!='native_pc_table_reference':raise ValueError('mapping document is not a new native measurement')
  if mapping['baseline_binary_sha256']!=new_sha or mapping['source_summary_sha256']!=sha(summary_path):raise ValueError('mapping bound to another new reference/summary')
  gate=checked({'path':mapping['reference_gate_path'],'sha256':mapping['reference_gate_sha256']})
  if gate['verdict']!='PASS' or gate['binary_sha256']!=new_sha:raise ValueError('new reference gate mismatch')
  fb=fold_bench[name];src=source_inv[name]
  if fb['experiment']!=src['experiment']:raise ValueError('source edit labels from different campaign')
  for field in ['functions_static','files_map']:
   rec=fb[field]
   if sha(rec['path'])!=rec['sha256']:raise ValueError('historical source catalog changed')
  catalog=[]
  for f in csv.DictReader(Path(fb['functions_static']['path']).open(),delimiter='\t'):
   if f['start'] and f['end']:
    catalog.append({'file':relative(f['file']),'start':int(f['start']),'end':int(f['end']),'pgo_name':f['pgo_name'],'demangled_name':f['demangled']})
  source_doc=checked(source_rows[name]);inputs[source_rows[name]['path']]=source_rows[name]['sha256'];capture_doc=None
  cap_record=capture_rows.get(name)
  if cap_record and cap_record.get('status')=='verified_capture_bound':
   capture_doc=checked(cap_record['bindings']);inputs[cap_record['bindings']['path']]=cap_record['bindings']['sha256']
  binder=Binder(name,new_sha,source_doc,capture_doc,Path(fb['files_map']['path']))
  catalog=index_functions(catalog);edited_index=index_functions(folds[name])
  complete=fb.get('membership_complete',fb.get('status')=='mapped');harness={relative(f['configured_file']) for f in src['harnesses']}|inferred_harness_files(mapping['rows'])
  baseline=read_set(bench['sets']['baseline_union']);optimized=read_set(bench['sets']['optimized_union']);b_only=read_set(bench['sets']['baseline_only']);o_only=read_set(bench['sets']['optimized_only'])
  if b_only!=baseline-optimized or o_only!=optimized-baseline:raise ValueError('exclusive-ID algebra mismatch')
  observed={r['edge_id']:r for r in mapping['rows']}
  if len(observed)!=len(mapping['rows']) or set(observed)!=baseline|optimized:raise ValueError('incomplete/duplicate mapped ID set')
  counts=collections.Counter();reasons=collections.Counter();unknown_reasons={d:collections.Counter() for d in ['any','final']};methods=collections.Counter()
  for edge,row in sorted(observed.items()):
   if row.get('mapping_basis')!='certified_native_compiler_pc_table':raise ValueError('unsupported or legacy mapping basis')
   if row['baseline_binary_sha256']!=new_sha:raise ValueError('old binary identity substituted into a new mapping')
   file=row.get('file');can_bind=bool(file) and row.get('status')=='verified' and unique_owner(row)
   proof=binder.bind(file) if can_bind else {'status':'unknown','reason':'missing_source_location_or_unique_physical_owner'}
   classified=classify_owner(row,catalog,edited_index,proof,complete,harness)
   reasons[classified['reason']]+=1
   for definition in ['any','final']:
    if classified[definition+'_class']=='unknown':unknown_reasons[definition][classified.get(definition+'_reason',classified['reason'])]+=1
   if proof['status']=='bound':methods[proof['method']]+=1
   counts['observed_ids']+=1;counts['unique_physical_owner_ids']+=unique_owner(row);counts['source_bytes_bound_ids']+=proof['status']=='bound'
   for group,yes in [('baseline',edge in baseline),('optimized',edge in optimized),('baseline_only',edge in b_only),('optimized_only',edge in o_only)]:
    if not yes:continue
    counts[group+'_ids']+=1;counts['pc_mapped_'+group+'_ids']+=1;counts['unique_physical_owner_'+group+'_ids']+=unique_owner(row);counts['source_bytes_bound_'+group+'_ids']+=proof['status']=='bound'
    for definition in ['any','final']:counts[definition+'_'+classified[definition+'_class']+'_'+group+'_ids']+=1
   if edge in b_only or edge in o_only:details.append({'benchmark':name,'edge_id':edge,'new_reference_binary_sha256':new_sha,'baseline_only':edge in b_only,'optimized_only':edge in o_only,'physical_owner_linkage':row.get('linkage_name'),'physical_source_file':file,'physical_source_line':row.get('line'),'source_transfer_proof':proof,**classified})
  total={'benchmark':name,'new_reference_binary_sha256':new_sha,'historical_source_reference_binary_sha256':src['baseline_original_sha256'],'deployed_edit_membership_complete':complete,**dict(counts),'classification_reason_counts':dict(reasons),'any_unknown_reason_counts':dict(unknown_reasons['any']),'final_unknown_reason_counts':dict(unknown_reasons['final']),'source_transfer_method_counts':dict(methods),'old_visibility_status_transfer':'not_attempted_requires_separate_exact_identity_proof'}
  for definition in ['any','final']:
   for klass in ['edited','unchanged','unknown','excluded_harness']:
    for group in ['baseline','optimized','baseline_only','optimized_only']:total.setdefault(f'{definition}_{klass}_{group}_ids',0)
   for klass in ['edited','unchanged']:
    bden=total[f'{definition}_{klass}_baseline_ids'];oden=total[f'{definition}_{klass}_optimized_ids'];total[f'{definition}_{klass}_baseline_only_rate']=total[f'{definition}_{klass}_baseline_only_ids']/bden if bden else None;total[f'{definition}_{klass}_optimized_only_rate']=total[f'{definition}_{klass}_optimized_only_ids']/oden if oden else None
   for group in ['baseline','optimized','baseline_only','optimized_only']:
    total[f'{definition}_classified_eligible_{group}_ids']=total[f'{definition}_edited_{group}_ids']+total[f'{definition}_unchanged_{group}_ids']
    total[f'{definition}_edited_fraction_of_classified_{group}_ids']=(total[f'{definition}_edited_{group}_ids']/total[f'{definition}_classified_eligible_{group}_ids'] if total[f'{definition}_classified_eligible_{group}_ids'] else None)
    if sum(total[f'{definition}_{k}_{group}_ids'] for k in ['edited','unchanged','unknown','excluded_harness'])!=total.get(group+'_ids',0):raise ValueError('classification partition mismatch')
  totals.append(total);inputs.update(binder.inputs)
 timeout_path=ROOT/'pc_table_replay/validation/timeout_old_reference_comparison_final.json';timeout_doc=load(timeout_path)
 checked({'path':timeout_doc['new_log_snapshot_path'],'sha256':timeout_doc['new_log_snapshot_sha256']})
 outcome=checked({'path':timeout_doc['final_new_log_status_path'],'sha256':timeout_doc['final_new_log_status_sha256']})
 logs=[r for r in outcome['logs'] if r['benchmark'] in names]
 if len(logs)!=20*len(names) or not all(r['replay_complete'] for r in logs):raise ValueError('incomplete final per-input outcome evidence')
 by_name={r['benchmark']:r for r in summary['benchmarks']}
 if any(r['baseline_binary_sha256']!=by_name[r['benchmark']]['baseline_binary_sha256'] for r in logs):raise ValueError('outcome audit belongs to another binary namespace')
 input_attempts=sum(r['input_attempts'] for r in logs)
 events=[e for e in timeout_doc['events'] if e['benchmark'] in names and e['new_event']=='timeout']
 timeout_count=len(events);new_timeout_count=sum(not e['same_event_in_original_reference'] for e in events)
 inputs[str(timeout_path)]=sha(timeout_path);inputs[timeout_doc['new_log_snapshot_path']]=timeout_doc['new_log_snapshot_sha256'];inputs[timeout_doc['final_new_log_status_path']]=timeout_doc['final_new_log_status_sha256'];inputs[str(Path(__file__).resolve())]=sha(__file__)
 output.mkdir(parents=True,exist_ok=True);result={'measurement_namespace':'native_pc_table_reference','completion_scope':'pilot_provisional' if len(names)!=22 else 'all22_input_aggregate','replay_protocol_qualifications':{'included_input_attempts':input_attempts,'outcome_audit_path':timeout_doc['final_new_log_status_path'],'outcome_audit_sha256':timeout_doc['final_new_log_status_sha256'],'observed_per_input_timeouts':timeout_count,'newly_observed_vs_old_reference_timeouts':new_timeout_count,'comparison_path':str(timeout_path),'comparison_sha256':sha(timeout_path),'interpretation':'Observed nonzero map IDs under the retained native reference replay protocol; a timeout can limit observed reachability. These counts are qualified measurements, not literal never-executed or removed CFG edges.'},'scope':'Descriptive source-level transfer of actually deployed edited-owner labels, separately any-deployed and final-deployed unions across ten optimized trials.','inputs':inputs,'benchmarks':totals,'limitations':['New binary SHA and bitmap namespace remain distinct from historical binaries.',f'Observed nonzero native byte-counter IDs can be absent through counter wrap; B-only does not prove a CFG edge was never executed. The included {input_attempts:,} input attempts contain {timeout_count} per-input timeouts, {new_timeout_count} newly observed versus the old reference; host, layout and instrumentation differences do not isolate their cause.','Source-edited owner is not proof of a semantically folded-away callee or literal eliminated edge.','Source/owner unknowns are not unchanged; SQLite partial negatives remain unknown.','No causal or independent-edge significance claim; group rates cover only classified source owners.']}
 (output/'source_edited_owner_overlap.json').write_text(json.dumps(result,indent=2)+'\n');(output/'exclusive_source_owner_details.json.gz').write_bytes(gzip.compress(json.dumps({'rows':details},separators=(',',':')).encode(),mtime=0))
 lines=['# Source-edited owner overlap on new native references','','These results use original project code in the separate PC-table reference namespace. Edited labels refer to baseline definitions changed in deployed optimized variants. Labels transfer through matching actual source bytes and a unique source definition; no historical binary identity or removal status is reused. Both any-deployed and final-deployed labels are retained. Counts are descriptive observed bitmap IDs, with unknowns excluded from within-group denominators.','','| Benchmark | B-only | Any edited | Any unchanged | Any unknown | O-only | Any edited | Any unknown |','|---|---:|---:|---:|---:|---:|---:|---:|']
 for r in totals:lines.append(f"| {r['benchmark']} | {r.get('baseline_only_ids',0)} | {r['any_edited_baseline_only_ids']} | {r['any_unchanged_baseline_only_ids']} | {r['any_unknown_baseline_only_ids']} | {r.get('optimized_only_ids',0)} | {r['any_edited_optimized_only_ids']} | {r['any_unknown_optimized_only_ids']} |")
 lines+=['',f'The JSON report includes baseline/optimized covered-ID denominators and exclusive-ID rates in edited and unchanged groups for each definition. The included {input_attempts:,} input attempts contain {timeout_count} per-input timeouts, including {new_timeout_count} newly observed versus the old reference; timeouts can limit observed reachability. Native byte counters can wrap to zero. An observed B-only ID is not proof of a never-executed or eliminated CFG edge. Edited owners are a source-change proxy, and the associations do not establish causality. Unknown/mismatched/ambiguous source owners and incomplete inventory negatives remain unknown. Historical physical-symbol visibility classifications remain pending separate proof.']
 (output/'source_edited_owner_overlap.md').write_text('\n'.join(lines)+'\n');return result

if __name__=='__main__':
 ap=argparse.ArgumentParser(description=__doc__);base=ROOT/'pc_table_replay';ap.add_argument('--mappings-index',type=Path,default=base/'mappings/index.json');ap.add_argument('--summary',type=Path,default=base/'edge_sets/results/exclusive_edge_summary.json');ap.add_argument('--manifest',type=Path,default=ROOT/'fold_edge_overlap/deployed_function_manifest_with_strict_supplements.json');ap.add_argument('--source-index',type=Path,default=base/'compiled_source_checksums/index.json');ap.add_argument('--capture-index',type=Path,default=base/'source_capture_verification/index.json');ap.add_argument('--output',type=Path,default=base/'fold_overlap');ap.add_argument('--allow-partial',action='store_true');a=ap.parse_args();r=analyze(a.mappings_index,a.summary,a.manifest,a.output,a.source_index,a.capture_index,a.allow_partial);print(len(r['benchmarks']),'benchmarks analyzed')
