#!/usr/bin/env python3
"""Positive-only source-edit overlap through strictly bound inline frames."""
import argparse,collections,csv,gzip,json
from pathlib import Path
from analyze_pc_table_fold_overlap import ROOT,load,sha,checked,norm,relative,unique_owner,Binder,index_functions,classify_owner,inferred_harness_files


def signature(f):return f.get('demangled_name') or f.get('demangled') or ''
def source_key(f):return (relative(f.get('source_relative_file') or f['file']),int(f['start']),int(f['end']),signature(f))
def frame_index(functions):
 out=collections.defaultdict(list)
 for f in functions:out[(relative(f.get('source_relative_file') or f['file']),signature(f))].append(f)
 return out

def match_frame(frame,catalog,edited,proof,complete,harness):
 """Only exact fully demangled source definitions can establish positives."""
 result={'status':'unknown','reason':'missing_inline_source_location','any_positive':False,'final_positive':False,'matching_function_ids':[],'any_deployed_trials':[],'final_trials':[]}
 file=relative(frame.get('source_relative_file') or frame.get('file') or '');line=frame.get('line');name=frame.get('function')
 if not file or type(line) is not int or line<=0 or not name or name=='??':return result
 if frame.get('file') and frame.get('source_relative_file') and relative(frame['file'])!=relative(frame['source_relative_file']):result['reason']='conflicting_inline_source_paths';return result
 if proof.get('status')!='bound':result['reason']=proof.get('reason','inline_source_identity_unknown');return result
 matches=[f for f in catalog.get((file,name),[]) if int(f['start'])<=line<=int(f['end'])]
 definitions={source_key(f):f for f in matches}
 if len(definitions)!=1:
  result['reason']='inline_signature_or_range_mismatch' if not definitions else 'ambiguous_inline_source_definition';return result
 key=next(iter(definitions));result['source_definition']={'file':key[0],'start':key[1],'end':key[2],'fully_demangled_signature':key[3]}
 if file in harness:result.update(status='excluded_harness',reason='configured_inline_harness_source');return result
 owners=[f for f in edited.get((file,name),[]) if source_key(f)==key]
 result['matching_function_ids']=sorted({f['function_id'] for f in owners})
 result['any_deployed_trials']=sorted({t for f in owners for t in f.get('any_deployed_trials',[])})
 result['final_trials']=sorted({t for f in owners for t in f.get('final_trials',[])})
 result['any_positive']=bool(result['any_deployed_trials']);result['final_positive']=bool(result['final_trials'])
 for definition in ['any','final']:result[definition+'_membership_status']='verified_edited_owner' if result[definition+'_positive'] else ('bound_owner_no_edited_match' if complete else 'unknown_partial_inventory')
 if result['any_positive']:result.update(status='verified_positive',reason='exact_inline_source_definition_edited')
 elif complete:result.update(status='bound_no_edited_owner_match',reason='no_positive_edited_owner_match_for_this_frame')
 else:result['reason']='partial_inventory_inline_nonmatch_unknown'
 return result


def inspect_inline_frames(row,catalog,edited,binder,complete,harness):
 if row.get('status')!='verified' or row.get('mapping_basis')!='certified_native_compiler_pc_table':return [],'unverified_compiler_pc_mapping'
 if not unique_owner(row):return [],'ambiguous_or_missing_physical_context'
 frames=row.get('inline_frames',[])
 if len(frames)<2:return [],'no_retained_inline_callee_frames'
 results=[]
 # llvm-addr2line -i emits innermost first and physical outermost last.
 for index,frame in enumerate(frames[:-1]):
  file=frame.get('file');proof=binder.bind(file) if file else {'status':'unknown','reason':'missing_inline_source_location'}
  result=match_frame(frame,catalog,edited,proof,complete,harness)
  results.append({'frame_index':index,'function':frame.get('function'),'file':file,'line':frame.get('line'),'source_transfer_proof':proof,**result})
 return results,None


def combine(direct,frames,definition):
 seeded=direct.get(definition+'_class')=='edited'
 inline=any(f[definition+'_positive'] for f in frames)
 return {'direct_positive':seeded,'inline_positive':inline,'additional_inline_positive':inline and not seeded,'combined_positive':seeded or inline}


def analyze(primary_path,details_path,index_path,output):
 primary=load(primary_path);details=load(details_path);index=load(index_path);direct_module=Path(__file__).with_name('analyze_pc_table_fold_overlap.py').resolve()
 if primary['inputs'].get(str(direct_module))!=sha(direct_module):raise ValueError('frozen primary implementation changed')
 manifest_path=ROOT/'fold_edge_overlap/deployed_function_manifest_with_strict_supplements.json';manifest=load(manifest_path);source_idx_path=ROOT/'pc_table_replay/compiled_source_checksums/index.json';capture_idx_path=ROOT/'pc_table_replay/source_capture_verification/index.json';inventory_path=ROOT/'pc_table_replay/source_inventory.json'
 for p in [manifest_path,source_idx_path,capture_idx_path,inventory_path,index_path]:
  expected=primary['inputs'].get(str(p))
  if expected is None:
   expected=primary['inputs'].get(str(p.relative_to(ROOT.parents[1]))) if p.is_relative_to(ROOT.parents[1]) else None
  if expected!=sha(p):raise ValueError('primary input changed before inline supplement: '+str(p))
 if primary['measurement_namespace']!='native_pc_table_reference' or primary['completion_scope']!='all22_input_aggregate':raise ValueError('requires frozen complete primary report')
 direct={(r['benchmark'],r['edge_id']):r for r in details['rows']}
 if len(direct)!=len(details['rows']):raise ValueError('duplicate frozen direct exclusive identity')
 fold_bench={r['benchmark']:r for r in manifest['benchmarks']};edited=collections.defaultdict(list)
 for f in manifest['functions']:edited[f['benchmark']].append(f)
 source_rows={r['benchmark']:r for r in load(source_idx_path)['rows']};capture_rows={r['benchmark']:r for r in load(capture_idx_path)['rows']};inventory={r['benchmark']:r for r in load(inventory_path)['rows']};primary_rows={r['benchmark']:r for r in primary['benchmarks']};all_rows=[];totals=[];reason_counts=collections.Counter()
 for item in index['benchmarks']:
  name=item['benchmark'];mapping=checked(item);new_sha=mapping['baseline_binary_sha256']
  if mapping.get('measurement_namespace')!='native_pc_table_reference' or sha(mapping['binary_path'])!=new_sha:raise ValueError('new mapped reference changed')
  if primary_rows[name]['new_reference_binary_sha256']!=new_sha:raise ValueError('inline/direct new reference mismatch')
  fb=fold_bench[name];src=inventory[name];catalog=[]
  for f in csv.DictReader(Path(fb['functions_static']['path']).open(),delimiter='\t'):
   if f['start'] and f['end']:catalog.append({'file':relative(f['file']),'start':int(f['start']),'end':int(f['end']),'demangled_name':f['demangled'],'pgo_name':f['pgo_name']})
  for field in ['functions_static','files_map']:
   if sha(fb[field]['path'])!=fb[field]['sha256']:raise ValueError('historical catalog changed')
  source_doc=checked(source_rows[name]);cap=capture_rows.get(name);cap_doc=checked(cap['bindings']) if cap and cap.get('status')=='verified_capture_bound' else None;binder=Binder(name,new_sha,source_doc,cap_doc,Path(fb['files_map']['path']));cindex=frame_index(catalog);eindex=frame_index(edited[name]);complete=fb.get('membership_complete',fb.get('status')=='mapped');harness={relative(r['configured_file']) for r in src['harnesses']}|inferred_harness_files(mapping['rows']);direct_cindex=index_functions(catalog);direct_eindex=index_functions(edited[name]);counts=collections.Counter()
  for row in mapping['rows']:
   if not row.get('baseline_only') and not row.get('optimized_only'):continue
   if row['baseline_binary_sha256']!=new_sha:raise ValueError('wrong new binary in inline mapping')
   key=name,row['edge_id']
   if key not in direct:raise ValueError('exclusive ID missing from frozen direct report')
   seed=direct[key]
   if row['baseline_only']!=seed['baseline_only'] or row['optimized_only']!=seed['optimized_only']:raise ValueError('inline mapping changes frozen exclusive membership')
   if seed['new_reference_binary_sha256']!=new_sha:raise ValueError('direct seed from another binary')
   physical_proof=binder.bind(row['file']) if row.get('file') and unique_owner(row) else {'status':'unknown'}
   repeated=classify_owner(row,direct_cindex,direct_eindex,physical_proof,complete,harness)
   if any(repeated[d+'_class']!=seed[d+'_class'] for d in ['any','final']):raise ValueError('frozen direct seed classification no longer reproduces')
   frames,context=inspect_inline_frames(row,cindex,eindex,binder,complete,harness)
   if (seed['any_class']=='edited' or seed['final_class']=='edited') and not unique_owner(row):raise ValueError('direct positive has ambiguous context')
   result={'benchmark':name,'edge_id':row['edge_id'],'new_reference_binary_sha256':new_sha,'baseline_only':row['baseline_only'],'optimized_only':row['optimized_only'],'primary_any_class':seed['any_class'],'primary_final_class':seed['final_class'],'physical_owner_linkage':row.get('linkage_name'),'physical_context_status':context or 'unique_elf_owner','inline_frames_evaluated':frames}
   group='baseline_only' if row['baseline_only'] else 'optimized_only';counts[group+'_ids']+=1
   if context:reason_counts[context]+=1
   for frame in frames:reason_counts[frame['reason']]+=1
   for definition in ['any','final']:
    relationship=combine(seed,frames,definition);result[definition]=relationship
    for field,value in relationship.items():counts[definition+'_'+field+'_'+group+'_ids']+=value
    counts[definition+'_no_verified_positive_'+group+'_ids']+=not relationship['combined_positive']
    if relationship['additional_inline_positive']:counts[definition+'_additional_inline_primary_'+seed[definition+'_class']+'_'+group+'_ids']+=1
   all_rows.append(result)
  total={'benchmark':name,'new_reference_binary_sha256':new_sha,**dict(counts)}
  for group in ['baseline_only','optimized_only']:
   if total.get(group+'_ids',0)!=primary_rows[name].get(group+'_ids',0):raise ValueError('supplement omits frozen exclusive IDs')
  for definition in ['any','final']:
   for group in ['baseline_only','optimized_only']:
    total.setdefault(group+'_ids',0)
    for kind in ['direct_positive','inline_positive','additional_inline_positive','combined_positive','no_verified_positive']:total.setdefault(f'{definition}_{kind}_{group}_ids',0)
    if total[f'{definition}_direct_positive_{group}_ids']!=primary_rows[name][f'{definition}_edited_{group}_ids']:raise ValueError('supplement altered frozen direct-positive count')
    if total[f'{definition}_combined_positive_{group}_ids']!=total[f'{definition}_direct_positive_{group}_ids']+total[f'{definition}_additional_inline_positive_{group}_ids']:raise ValueError('double-counted inline ID')
   total[definition+'_unique_positive_inline_function_ids']=sorted({fid for r in all_rows if r['benchmark']==name for f in r['inline_frames_evaluated'] if f[definition+'_positive'] for fid in f['matching_function_ids']})
  totals.append(total)
 output.mkdir(parents=True,exist_ok=True)
 result={'measurement_namespace':'native_pc_table_reference','scope':'Positive-only direct-or-retained-inline-frame association with deployed source-edited definitions.','inputs':{str(p):sha(p) for p in [primary_path,details_path,index_path,manifest_path,source_idx_path,capture_idx_path,inventory_path,direct_module,Path(__file__).resolve()]},'definition':'Only frames before the physical outermost frame are inline-callee candidates. Source bytes plus exact normalized file/inclusive range/fully demangled signature required; no fuzzy names. ABI variants sharing an exact source definition collapse at source-definition level.','benchmarks':totals,'frame_reason_counts':dict(reason_counts),'replay_protocol_qualifications':primary['replay_protocol_qualifications'],'limitations':['Additional inline matches are source-edit proxies, not proof of semantic fold removal or causality.','No verified positive is not unchanged: unresolved/unrecorded frames and partial inventories remain unknown.','No out-of-line downstream relationship is inferred.','Covered-ID denominators from the direct-owner report must not be reused for this expanded relationship.','Counter wrap and the 33 per-input timeouts qualify the observed nonzero-ID measurements.']}
 (output/'inline_frame_overlap.json').write_text(json.dumps(result,indent=2)+'\n');(output/'inline_frame_overlap.details.json.gz').write_bytes(gzip.compress(json.dumps({'rows':all_rows},separators=(',',':')).encode(),mtime=0));lines=['# Positive overlap through retained inline frames','','This separate supplement preserves every frozen direct-owner positive. Additional positives require an exact source-bound inline definition. Remaining IDs are not classified as unchanged. No out-of-line or causal relationship is inferred.','','| Benchmark | B-only | Direct any | Additional inline any | Combined any | O-only | Additional inline any |','|---|---:|---:|---:|---:|---:|---:|']
 for r in totals:lines.append(f"| {r['benchmark']} | {r['baseline_only_ids']} | {r['any_direct_positive_baseline_only_ids']} | {r['any_additional_inline_positive_baseline_only_ids']} | {r['any_combined_positive_baseline_only_ids']} | {r['optimized_only_ids']} | {r['any_additional_inline_positive_optimized_only_ids']} |")
 lines+=['','Any-deployed and final-deployed exposures are stored separately in JSON. This is a positive-only source-edit association, with unresolved frames retained explicitly. It does not identify literal removed or never-executed CFG edges; native counter wrap and bounded input timeouts still apply. The primary direct-owner denominators are not denominators for this expanded relationship.'];(output/'inline_frame_overlap.md').write_text('\n'.join(lines)+'\n');return result

if __name__=='__main__':
 ap=argparse.ArgumentParser(description=__doc__);base=ROOT/'pc_table_replay';ap.add_argument('--primary',type=Path,default=base/'fold_overlap/source_edited_owner_overlap.json');ap.add_argument('--details',type=Path,default=base/'fold_overlap/exclusive_source_owner_details.json.gz');ap.add_argument('--mappings-index',type=Path,default=base/'mappings/index.json');ap.add_argument('--output',type=Path,default=base/'fold_overlap');a=ap.parse_args();r=analyze(a.primary,a.details,a.mappings_index,a.output);print(len(r['benchmarks']),'benchmarks, inline positive supplement complete')
