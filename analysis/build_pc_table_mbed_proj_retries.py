#!/usr/bin/env python3
"""Build separate corpus-analysis references in original images, locally."""
import argparse,concurrent.futures,gzip,hashlib,json,os,shutil,subprocess,time,uuid,threading
from pathlib import Path
from elftools.elf.elffile import ELFFile
REPO=Path(__file__).resolve().parents[1];DATA=REPO/'data/paper/pc_table_replay';D=['docker','-H','unix:///tmp/paper-edge-dind/docker.sock']
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def atomic(p,j):t=p.with_suffix('.tmp');t.write_text(json.dumps(j,indent=2)+'\n');t.replace(p)
PUBLISH_LOCK=threading.Lock()
def publish(result):
 # Independent retry ownership: canonical main producer owns global manifest.
 return None

def build(row,root,cpus,jobs):
 bench=row['benchmark'];out=root/'builds'/bench
 if (out/'build_result.json').exists():
  previous=json.load(open(out/'build_result.json'))
  if previous.get('status') in ['built_pending_independent_validation','validated_reference_ready']:
   assert sha(Path(previous['baseline_bin'])/previous['fuzz_target'])==previous['new_binary_sha256'] and previous['image_id']==row['image_id']
   print(bench,'reused_frozen_reference',flush=True);return previous
  raise RuntimeError('Existing failed build requires explicit isolated retry directory: '+str(out))
 out.mkdir(parents=True,exist_ok=True);(out/'bin').mkdir(exist_ok=True);atomic(out/'build_input.json',row);name='paper-pctable-build-'+bench[:35]+'-'+uuid.uuid4().hex[:8];helper=DATA/'prerequisite_adapters/build_native_reference_mbed_proj.py';snapshot=out/'build_helper.py';shutil.copy2(helper,snapshot);helper=snapshot;start=time.time()
 cmd=D+['run','--rm','-v',str(DATA/'prerequisite_adapters/mbed_proj_adapter.py')+':/analysis/prereq.py:ro','-v',str(Path('/home/sefcom/bena/paper-edge-sets-20261108/pc_table_replay/prerequisites')/bench)+':/prerequisite_payload:ro','-v',str(Path('/home/sefcom/bena/paper-edge-sets-20261108/pc_table_replay/prerequisites')/(bench+'.payload_manifest.json'))+':/prerequisite_manifest.json:ro','--name',name,'--network','none','--cpuset-cpus',cpus,'--memory','24g','--memory-swap','24g','-e','BUILD_JOBS='+str(jobs),'-e','PYTHONPATH=/src','-v',str(row['source_root'])+':/archived:ro','-v',str(row['source_manifest']['path'])+':/source_manifest.gz:ro','-v',str(helper)+':/analysis/build.py:ro','-v',str(out)+':/evidence','-v',str(out/'bin')+':/out','--entrypoint','python3',row['image_id'],'/analysis/build.py']
 atomic(out/'launch.json',{'argv':cmd,'started_unix':start,'build_helper_sha256':sha(helper),'source_inventory_sha256':sha(DATA/'source_inventory.json'),'cpu_set':cpus,'build_jobs':jobs})
 try:
  with (out/'build.log').open('wb') as f:p=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,timeout=5400)
  result={'benchmark':bench,'status':'build_failed','returncode':p.returncode,'elapsed_seconds':time.time()-start,'build_proof_path':str(out/'build_metadata.json'),'build_log':str(out/'build.log')}
  if p.returncode==0:
   binary=out/'bin'/row['selection']['fuzz_target'];meta=json.load(open(out/'build_metadata.json'));assert meta['build_complete'] and meta['binary_sha256']==sha(binary)
   with binary.open('rb') as f:
    elf=ELFFile(f);g=elf.get_section_by_name('__sancov_guards');pcs=elf.get_section_by_name('__sancov_pcs');assert g and pcs and g['sh_size']//4==pcs['sh_size']//16 and g.data()==b'\0'*g['sh_size'];count=g['sh_size']//4
   atomic(out/'pc_table_proof.json',{'binary_sha256':sha(binary),'guard_count':count,'pc_count':count,'paired_cardinality':True,'zero_initial_guards':True,'scope':'Basic producer structural check; independent runtime/mapping gate required.'})
   result.update({'status':'built_pending_independent_validation','baseline_bin':str(out/'bin'),'fuzz_target':row['selection']['fuzz_target'],'new_binary_sha256':sha(binary),'image_id':row['image_id'],'guard_count':count,'pc_count':count,'new_pc_table_proof_path':str(out/'pc_table_proof.json')})
  
  if result.get('status')=='built_pending_independent_validation':
   files=[]
   for path in sorted((out/'bin').rglob('*')):
    if path.is_file():
     path.chmod(0o555 if os.access(path,os.X_OK) else 0o444);files.append({'path':str(path.relative_to(out/'bin')),'sha256':sha(path),'mode':oct(path.stat().st_mode&0o777)})
   (out/'bin').chmod(0o555);atomic(out/'frozen_bin_manifest.json',files);result.update({'frozen_bin_manifest_path':str(out/'frozen_bin_manifest.json'),'frozen_bin_manifest_sha256':sha(out/'frozen_bin_manifest.json')})
  atomic(out/'build_result.json',result);publish(result);print(bench,result['status'],round(time.time()-start,1),flush=True);return result
 except BaseException as e:
  subprocess.run(D+['rm','-f',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  result={'benchmark':bench,'status':'build_failed_exception','exception':repr(e),'elapsed_seconds':time.time()-start,'build_log':str(out/'build.log')};atomic(out/'build_result.json',result);publish(result);print(bench,result,flush=True);return result

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--benchmarks',nargs='+');ap.add_argument('--scratch',default='/home/sefcom/bena/paper-edge-sets-20261108/pc_table_replay/retries/pinned-offline-mbed-proj-v1');ap.add_argument('--workers',type=int,default=2);args=ap.parse_args();root=Path(args.scratch);root.mkdir(parents=True,exist_ok=True);rows=json.load(open(DATA/'source_inventory.json'))['rows'];rows=[r for r in rows if r['benchmark'] in ['mbedtls_fuzz_dtlsclient','proj4_proj_crs_to_crs_fuzzer'] and (not args.benchmarks or r['benchmark'] in args.benchmarks)];cpus=['0-3','4-7'];assert args.workers<=2
 # Immutable image IDs, not tags; missing images are deferred without a build.
 ready=[];results=[]
 for r in rows:
  p=subprocess.run(D+['inspect',r['image_id']],capture_output=True)
  if p.returncode:results.append({'benchmark':r['benchmark'],'status':'deferred_missing_original_image','image_id':r['image_id']})
  else:ready.append(r)
 # Each lane owns its fixed CPU set; no overlapping builds within a lane.
 def lane(k):return [build(r,root,cpus[k],4) for r in ready[k::args.workers]]
 with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
  for batch in pool.map(lane,range(args.workers)):results.extend(batch)
 atomic(root/'build_batch_results.json',{'rows':results,'helper_sha256':sha(DATA/'build_tools/build_native_reference.py')});print('BUILD_BATCH_COMPLETE',len(results),flush=True)
if __name__=='__main__':main()
