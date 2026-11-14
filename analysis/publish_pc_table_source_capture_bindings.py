"""Bind direct build captures or bit-identical verification captures to references."""
import argparse,gzip,hashlib,json,posixpath,datetime
from pathlib import Path
REPO=Path(__file__).resolve().parents[1];DATA=REPO/'data/paper/pc_table_replay'
def sha(p):
 with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def evidence(p):p=Path(p);return {'path':str(p),'sha256':sha(p),'bytes':p.stat().st_size}
def bind(bench,directory,reference,inventory,method,output):
 cap=directory/'postbuild_source_hashes.json.gz';meta=json.load(open(directory/'build_metadata.json'));assert meta['binary_sha256']==reference['new_binary_sha256'];assert sha(cap)==meta['postbuild_source_capture_sha256'];path=output/(bench+'.json.gz')
 if path.is_file():
  cached=json.load(gzip.open(path,'rt'))
  if cached.get('proof_method')==method and cached['frozen_binary_sha256']==reference['new_binary_sha256'] and cached['capture']['sha256']==meta['postbuild_source_capture_sha256'] and cached['build_helper']['sha256']==sha(directory/'build_helper.py'):
   return {'benchmark':bench,'frozen_reference_path':str(Path(reference['baseline_bin'])/reference['fuzz_target']),'frozen_binary_sha256':reference['new_binary_sha256'],'status':'verified_capture_bound','proof_method':method,'capture_build_dir':str(directory),'exact_binary_match':True,'verification_binary_sha256':reference['new_binary_sha256'] if method=='bit_identical_verification_build_capture' else None,'capture':evidence(cap),'bindings':evidence(path),'bound_regular_files':len(cached['source_bindings']),'unresolved_input_entries':len(cached['unresolved_input_entries']),'frozen_reference_modified':False}
 payload=json.load(gzip.open(cap,'rt'));assert payload['capture_count']==1;bindings={};unresolved=[];source_root=Path(inventory['source_root'])
 for item in payload['input_entries']:
  name=item['path'];current=item['postbuild_sha256']
  if item['status']=='unchanged' and current and not current.startswith('symlink:'):
   p=source_root/name;assert p.is_file() and not p.is_symlink() and sha(p)==current
   bindings['/src/'+posixpath.normpath(name)]={'file':'/src/'+posixpath.normpath(name),'sha256':current,'source_path':str(p),'source_kind':'unchanged_archived_regular_file'}
  else:unresolved.append(item)
 for item in payload['retained_changed_generated_sources']:
  p=directory/'build_source_snapshot'/item['path'];assert p.is_file() and sha(p)==item['sha256'];name='/src/'+posixpath.normpath(item['path']);bindings[name]={'file':name,'sha256':item['sha256'],'source_path':str(p),'source_kind':item['status']}
 record={'benchmark':bench,'frozen_binary_sha256':reference['new_binary_sha256'],'verification_binary_sha256':reference['new_binary_sha256'] if method=='bit_identical_verification_build_capture' else None,'proof_method':method,'binding':'Direct published-build capture or full verification target SHA256 exactly equals frozen reference. Snapshot after main build/before source restore. File/CU membership, catalog hashes and preprocessor gates still required; not every retained file is linked.','capture':evidence(cap),'build_helper':evidence(directory/'build_helper.py'),'source_bindings':list(bindings.values()),'unresolved_input_entries':unresolved};path=output/(bench+'.json.gz');temp=path.with_suffix('.tmp');temp.write_bytes(gzip.compress(json.dumps(record,sort_keys=True,separators=(',',':')).encode(),mtime=0));temp.replace(path)
 return {'benchmark':bench,'frozen_reference_path':str(Path(reference['baseline_bin'])/reference['fuzz_target']),'frozen_binary_sha256':reference['new_binary_sha256'],'status':'verified_capture_bound','proof_method':method,'capture_build_dir':str(directory),'exact_binary_match':True,'verification_binary_sha256':reference['new_binary_sha256'] if method=='bit_identical_verification_build_capture' else None,'capture':evidence(cap),'bindings':evidence(path),'bound_regular_files':len(bindings),'unresolved_input_entries':len(unresolved),'frozen_reference_modified':False}
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,action='append');a=ap.parse_args();roots=a.root or [Path('/home/sefcom/bena/paper-edge-sets-20261108/pc_table_replay/source_capture_verification/v1')];out=DATA/'source_capture_verification';out.mkdir(exist_ok=True);frozen={r['benchmark']:r for r in json.load(open(DATA/'build_manifest.json'))['rows'] if r.get('new_binary_sha256')};inventory={r['benchmark']:r for r in json.load(open(DATA/'source_inventory.json'))['rows']};rows={};attempts=[]
 for bench,reference in frozen.items():
  target=Path(reference['baseline_bin'])/reference['fuzz_target'];assert sha(target)==reference['new_binary_sha256'];directory=Path(reference['build_proof_path']).parent;meta=json.load(open(directory/'build_metadata.json'))
  if meta.get('postbuild_source_capture_sha256'):rows[bench]=bind(bench,directory,reference,inventory[bench],'direct_published_build_capture',out)
 for root in roots:
  for directory in sorted((root/'builds').iterdir()):
   rp=directory/'build_result.json'
   if not rp.is_file():continue
   result=json.load(open(rp));bench=result['benchmark'];reference=frozen[bench];row={'benchmark':bench,'frozen_binary_sha256':reference['new_binary_sha256'],'verification_result':evidence(rp),'verification_dir':str(directory),'cpu_set':json.load(open(directory/'launch.json'))['cpu_set'],'compiler_threads':4,'frozen_reference_modified':False}
   if result.get('status') not in ['built_pending_independent_validation','validated_reference_ready']:row['status']='verification_build_failed';attempts.append(row);rows.setdefault(bench,row);continue
   actual=Path(result['baseline_bin'])/result['fuzz_target'];digest=sha(actual);assert digest==result['new_binary_sha256'];row.update(verification_binary_sha256=digest,exact_binary_match=digest==reference['new_binary_sha256'])
   if not row['exact_binary_match']:row['status']='binary_mismatch_sources_unbound';attempts.append(row);rows.setdefault(bench,row);continue
   row['status']='bit_identical_verification_build';attempts.append(row)
   if bench not in rows:rows[bench]=bind(bench,directory,reference,inventory[bench],'bit_identical_verification_build_capture',out)
 index={'schema_version':2,'generated_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'scope':'Direct published captures preferred. Otherwise source-capture verification only when FULL target SHA256 matches frozen reference. Published references/replays unchanged; mismatches never replace/cherry-pick published data. A later verification mismatch does not invalidate a direct source capture from the actual frozen build.','frozen_manifest_sha256':sha(DATA/'build_manifest.json'),'source_inventory_sha256':sha(DATA/'source_inventory.json'),'verification_roots':[str(r) for r in roots],'rows':list(rows.values()),'verification_attempts':attempts};temp=out/'index.tmp';temp.write_text(json.dumps(index,indent=2)+'\n');temp.replace(out/'index.json');print([(r['benchmark'],r['status'],r.get('proof_method'),r.get('bound_regular_files')) for r in rows.values()])
if __name__=='__main__':main()
