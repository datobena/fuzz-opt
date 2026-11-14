#!/usr/bin/env python3
"""Local target-execution-free image/DSO guard-numbering prerequisites."""
import hashlib,json,subprocess,re,uuid
from pathlib import Path
from elftools.elf.elffile import ELFFile
D=['docker','-H','unix:///tmp/paper-edge-dind/docker.sock']
def cmd(*a):return subprocess.check_output(D+list(a),text=True)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def elfinfo(p):
 with p.open('rb') as f:
  e=ELFFile(f);dyn=e.get_section_by_name('.dynamic');needed=[];paths=[]
  if dyn:
   for t in dyn.iter_tags():
    if t.entry.d_tag=='DT_NEEDED':needed.append(t.needed)
    if t.entry.d_tag in ['DT_RUNPATH','DT_RPATH']:paths.append(getattr(t,'runpath',getattr(t,'rpath','')))
  instrumented=any('sancov' in x.name for x in e.iter_sections());symbols=[]
  for sn in ['.dynsym','.symtab']:
   st=e.get_section_by_name(sn)
   if st:symbols.extend(s.name for s in st.iter_symbols())
  return {'needed':needed,'search_paths':paths,'has_sancov_sections':instrumented,'has_guard_init_symbol':'__sanitizer_cov_trace_pc_guard_init' in symbols}
def main():
 root=Path('data/paper/fold_edge_overlap/runtime_image_evidence');root.mkdir(exist_ok=True);inv=json.load(open('data/paper/fold_edge_overlap/instrumentation_inventory.json'));jobs=json.load(open('data/paper/edge_sets/replay_plan.json'))['jobs'];index={r['benchmark']:r for r in jobs};results=[]
 available={r['benchmark'] for r in json.load(open('data/paper/fold_edge_overlap/local_image_availability.json')) if r['local_image_available']}
 for r in inv:
  if r['benchmark'] not in available:continue
  previous=root/r['benchmark']/'proof.json'
  if previous.exists():results.append(json.load(open(previous)));continue
  bench=r['benchmark'];job=index[bench];image=job['image_id'];out=root/bench;out.mkdir(exist_ok=True);info=json.loads(cmd('inspect',image))[0];assert info['Id']==image
  env=dict(v.split('=',1) for v in info['Config'].get('Env',[]) if '=' in v)
  forbidden=['AFL_DISABLE_LLVM_INSTRUMENTATION','AFL_IGNORE_PROBLEMS_COVERAGE','AFL_DUMP_MAP_SIZE','AFL_INST_RATIO','AFL_IGNORE_PROBLEMS','AFL_PRELOAD','LD_PRELOAD','LD_LIBRARY_PATH'];assert not any(env.get(k) for k in forbidden)
  cid=cmd('create','--name','paper-guard-static-'+uuid.uuid4().hex[:12],'--network','none','--read-only','--entrypoint','/bin/true',image).strip();libs=[]
  try:
   subprocess.run(D+['cp','-L',cid+':/etc/ld.so.cache',str(out/'ld.so.cache')],check=True,capture_output=True)
   cache=subprocess.check_output(['ldconfig','-p','-C',str(out/'ld.so.cache')],text=True);(out/'ldconfig.txt').write_text(cache)
   lookup={}
   for line in cache.splitlines():
    m=re.match(r'\s*(\S+) \(([^)]+)\) => (\S+)',line)
    if m and 'x86-64' in m[2]:lookup.setdefault(m[1],[]).append(m[3])
   maininfo=elfinfo(Path(r['binary']));search_absence=[]
   for search in maininfo['search_paths']:
    assert search=='/ORIGIN/lib',search
    probe=subprocess.run(D+['cp',cid+':'+search,str(out/'search-path-probe')],capture_output=True,text=True)
    assert probe.returncode!=0 and ('Could not find' in probe.stderr or 'no such' in probe.stderr.lower()),probe.stderr
    search_absence.append({'path':search,'docker_cp_returncode':probe.returncode,'stderr':probe.stderr})
   maininfo['search_path_absence_proofs']=search_absence
   pending=maininfo['needed']+['ld-linux-x86-64.so.2'];seen=set()
   while pending:
    name=pending.pop()
    if name in seen:continue
    seen.add(name);paths=lookup.get(name,['/lib64/'+name] if name=='ld-linux-x86-64.so.2' else[]);assert paths,(bench,name)
    for n,path in enumerate(sorted(set(paths))):
     dest=out/(name+'.'+str(n)+'.elf');subprocess.run(D+['cp','-L',cid+':'+path,str(dest)],check=True,capture_output=True);ei=elfinfo(dest);assert not ei['has_sancov_sections'] and not ei['has_guard_init_symbol'] and not ei['search_paths'],(bench,name,ei)
     libs.append({'name':name,'image_path':path,'sha256':digest(dest),'size':dest.stat().st_size,**ei});pending.extend(ei['needed'])
   state=json.loads(cmd('inspect',cid))[0]['State'];assert state['Status']=='created' and state['StartedAt'].startswith('0001-')
   result={'benchmark':bench,'image_id':image,'baseline_binary_sha256':digest(Path(r['binary'])),'container_never_started':True,'image_env_forbidden_overrides':{k:env.get(k) for k in forbidden},'main_dynamic':maininfo,'libraries':libs,'complete_dependency_closure_uninstrumented':True};(out/'proof.json').write_text(json.dumps(result,indent=2)+'\n');results.append(result);print(bench,'PASS',len(libs),flush=True)
  finally:cmd('rm',cid)
 (root/'proofs.json').write_text(json.dumps(results,indent=2)+'\n')
if __name__=='__main__':main()
