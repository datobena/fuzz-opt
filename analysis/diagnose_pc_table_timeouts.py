"""One-attempt fresh single-input 60s diagnostics, separate from primary replays."""
import collections,concurrent.futures,datetime,gzip,hashlib,json,os,re,shutil,subprocess,time,uuid
from pathlib import Path
REPO=Path(__file__).resolve().parents[1];DATA=REPO/'data/paper/pc_table_replay';ROOT=Path('/home/sefcom/bena/paper-edge-sets-20261108/pc_table_replay/timeout_diagnostics/fresh-single-input-60s-v1');D=['docker','-H','unix:///tmp/paper-edge-dind/docker.sock']
def sha(p):
 with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def atomic(p,j):t=p.with_suffix('.tmp');t.write_text(json.dumps(j,indent=2)+'\n');t.replace(p)
def evidence(p):p=Path(p);return {'path':str(p),'sha256':sha(p),'bytes':p.stat().st_size}
def load_ids(p):
 with gzip.open(p,'rt') as f:return set(json.load(f))
def main():
 ROOT.mkdir(parents=True,exist_ok=False);source=DATA/'validation/timeout_old_reference_comparison.json';raw=json.load(open(source));events=[e for e in raw['events'] if e['new_event']=='timeout' and not e['same_event_in_original_reference']];assert len(events)==21;refs={r['benchmark']:r for r in json.load(open(DATA/'build_manifest.json'))['rows']};jobs={(j['benchmark'],j['arm']+'_'+j['trial']):j for j in json.load(open(DATA/'original_jobs.json'))['jobs']};grouped={};primary=ROOT/'primary_integrity_before.json';before=[]
 for e in events:
  bench=e['benchmark'];ref=refs[bench];target=Path(ref['baseline_bin'])/ref['fuzz_target'];assert sha(target)==ref['new_binary_sha256'];j=jobs[(bench,e['trial'])];p=Path(j['queue_dir'])/e['input'];assert sha(p)==e['input_sha256'];key=(bench,ref['new_binary_sha256'],e['input_sha256']);item=grouped.setdefault(key,{'benchmark':bench,'binary_sha256':ref['new_binary_sha256'],'input_sha256':e['input_sha256'],'source_input':str(p),'image_id':ref['image_id'],'baseline_bin':ref['baseline_bin'],'fuzz_target':ref['fuzz_target'],'events':[]});item['events'].append(e)
  tr=Path(e['new_reference_log_path']).parent
  for name in ['result.json','edges.json.gz','replay.log','command.json']:
   q=tr/name
   if q.is_file():before.append(evidence(q))
  before.append(evidence(target))
 before=list({r['path']:r for r in before}.values());atomic(primary,before);items=list(grouped.values());plan={'protocol':'DIAGNOSTIC fresh-single-input 60000ms v1; NOT frozen primary helper protocol','script_sha256':sha(__file__),'event_source':evidence(source),'selected_new_timeout_events':len(events),'unique_jobs':len(items),'dedup_key':['benchmark','frozen_binary_sha256','input_sha256'],'budget_ms':60000,'max_concurrent_jobs':8,'cpu_lanes':list(range(8)),'memory_limit':'4g','network':'none','attempts_per_unique_job':1,'primary_results_modified':False,'state_caveat':'Fresh single-input process/forkserver state differs from ordered whole-trial replay. No fresh-map union is substituted into primary data. Observed nonzero IDs do not prove never-executed guards.','jobs':items};atomic(ROOT/'plan.json',plan);print('PLAN',len(events),'events',len(items),'uniquejobs',flush=True)
 def run(item,cpu):
  entered=time.monotonic();identity=hashlib.sha256(json.dumps([item['benchmark'],item['binary_sha256'],item['input_sha256']],separators=(',',':')).encode()).hexdigest();out=ROOT/'jobs'/identity;out.mkdir(parents=True,exist_ok=False);inp=out/'input';link='hardlink'
  try:os.link(item['source_input'],inp)
  except OSError:shutil.copy2(item['source_input'],inp);link='copy2'
  assert sha(inp)==item['input_sha256'];(out/'replay_order.txt').write_text('/input/input\n');name='paper-timeout60-'+identity[:12]+'-'+uuid.uuid4().hex[:6];target='/out/'+item['fuzz_target'];body='m=$(AFL_DUMP_MAP_SIZE=1 '+target+' 2>/w/map_size.stderr); printf \'%s\\n\' "$m" >/w/map_size.stdout; case "$m" in ""|*[!0-9]*) ;; *) export AFL_MAP_SIZE="$m";; esac; exec /out/afl-showmap -I /w/replay_order.txt -o /w/maps -t 60000+ -m none -- '+target+' >/w/replay.log 2>/w/replay.stderr';cmd=D+['run','--rm','--name',name,'--privileged','--network','none','--cpuset-cpus',str(cpu),'--memory','4g','--memory-swap','4g','--user',str(os.getuid())+':'+str(os.getgid()),'-e','HOME=/tmp','-e','AFL_NO_AFFINITY=1','-e','AFL_SKIP_CPUFREQ=1','-e','AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1','-e','ASAN_OPTIONS=detect_leaks=0','-e','AFL_PRINT_FILENAMES=1','-v',item['baseline_bin']+':/out:ro','-v',str(inp)+':/input/input:ro','-v',str(out)+':/w','--entrypoint','/bin/bash',item['image_id'],'-lc',body];atomic(out/'command.json',{'protocol':plan['protocol'],'script_sha256':plan['script_sha256'],'argv':cmd,'budget_ms':60000,'outer_safety_timeout_s':130,'map_size_probe':'Separate constructor metadata query matching original protocol; does not replay input.'});result={**item,'diagnostic_id':identity,'cpu':cpu,'input_staging':link,'protocol':plan['protocol'],'script_sha256':plan['script_sha256'],'started_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'attempt':1,'command':evidence(out/'command.json')}
  try:
   with (out/'docker.stdout').open('wb') as so,(out/'docker.stderr').open('wb') as se:p=subprocess.run(cmd,stdout=so,stderr=se,timeout=130)
   result['returncode']=p.returncode;result['outer_safety_timeout']=False
  except subprocess.TimeoutExpired:
   result['returncode']=None;result['outer_safety_timeout']=True;subprocess.run(D+['rm','-f',name],capture_output=True)
  result['duration_s']=time.monotonic()-entered;log=(out/'replay.log').read_text(errors='replace') if (out/'replay.log').exists() else '';result['log_reports_timeout']='Program timed out' in log;result['log_reports_crash']='Program crashed' in log;result['processed_one_input']=bool(re.search(r'Processed\s+1\s+input',log));result['outcome']='outer_timeout' if result['outer_safety_timeout'] else ('input_timeout_60s' if result['log_reports_timeout'] else ('input_crash' if result['log_reports_crash'] else ('completed' if result['returncode']==0 and result['processed_one_input'] else 'infrastructure_or_unclassified_error')));maps=sorted(p for p in (out/'maps').rglob('*') if p.is_file()) if (out/'maps').is_dir() else [];observed=set();maprecords=[]
  for path in maps:
   for line in path.read_text().splitlines():
    if ':' in line:
     key,value=line.split(':',1)
     if int(value):observed.add(int(key))
   maprecords.append(evidence(path))
  ids_path=out/'observed_nonzero_ids.json.gz';ids_path.write_bytes(gzip.compress(json.dumps(sorted(observed),separators=(',',':')).encode(),mtime=0));result.update(observed_nonzero_id_count=len(observed),observed_ids=evidence(ids_path),maps=maprecords,affected_event_count=len(item['events']),comparison_scope='Fresh input map versus each affected whole-trial PRIMARY union; not a per-input ordered-state comparison.');comparisons=[]
  for event in item['events']:
   trial=Path(event['new_reference_log_path']).parent;pr=json.load(open(trial/'result.json'));assert pr['baseline_binary_sha256']==item['binary_sha256'];edgepath=trial/'edges.json.gz';union=load_ids(edgepath);comparisons.append({'trial':event['trial'],'primary_trial_edges':evidence(edgepath),'primary_union_count':len(union),'fresh_ids_outside_primary_trial_union':sorted(observed-union),'fresh_ids_in_primary_trial_union':len(observed&union)})
  result['comparisons']=comparisons;result['artifacts']=[evidence(p) for p in sorted(out.rglob('*')) if p.is_file() and p.name!='result.json'];atomic(out/'result.json',result);print(item['benchmark'],identity[:12],result['outcome'],round(result['duration_s'],3),len(observed),flush=True);return result
 def lane(cpu):return [run(item,cpu) for item in items[cpu::8]]
 results=[]
 with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
  for batch in pool.map(lane,range(8)):results.extend(batch)
 after=[{**r,'current_sha256':sha(r['path'])} for r in before];assert all(r['sha256']==r['current_sha256'] for r in after);atomic(ROOT/'primary_integrity_after.json',after);report={**{k:v for k,v in plan.items() if k!='jobs'},'results':results,'outcome_counts':dict(collections.Counter(r['outcome'] for r in results)),'duration_over_5s_count':sum(r['duration_s']>5 for r in results),'any_fresh_ids_outside_affected_primary_trial_union':any(c['fresh_ids_outside_primary_trial_union'] for r in results for c in r['comparisons']),'primary_integrity_unchanged':True,'scratch_root':str(ROOT),'primary_integrity_before':evidence(primary),'primary_integrity_after':evidence(ROOT/'primary_integrity_after.json')};atomic(ROOT/'report.json',report);dest=DATA/'timeout_diagnostics';dest.mkdir(exist_ok=True);atomic(dest/'fresh_single_input_60s.json',report);print('COMPLETE',report['outcome_counts'],flush=True)
if __name__=='__main__':main()
