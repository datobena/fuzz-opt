#!/usr/bin/env python3
import hashlib,json,os,subprocess,uuid
from pathlib import Path
REPO=Path(__file__).resolve().parents[1];DATA=REPO/'data/paper/pc_table_replay';ROOT=Path('/home/sefcom/bena/paper-edge-sets-20261108/pc_table_replay/prerequisites')
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 rows=json.load(open(DATA/'source_inventory.json'))['rows'];results=[]
 for r in rows:
  b=r['benchmark']
  if b not in ['mbedtls_fuzz_dtlsclient','proj4_proj_crs_to_crs_fuzzer']:continue
  prior=json.load(open(r['previous_basecov_build_manifest']['path']));image=prior['builder_image_id'];out=ROOT/b;out.mkdir(parents=True,exist_ok=True);cid=subprocess.check_output(['docker','create','--name','paper-pctable-prereq-'+uuid.uuid4().hex[:12],'--network','none','--entrypoint','/bin/true',image],text=True).strip()
  try:
   specs=[('/usr/local/lib/python3.8/site-packages','site-packages'),('/pip_freeze.txt','pip_freeze.txt')] if b.startswith('mbedtls') else [('/usr/include/sqlite3.h','sqlite3.h'),('/usr/include/sqlite3ext.h','sqlite3ext.h'),('/usr/lib/x86_64-linux-gnu/libsqlite3.a','libsqlite3.a'),('/usr/lib/x86_64-linux-gnu/pkgconfig/sqlite3.pc','sqlite3.pc'),('/var/lib/dpkg/status','dpkg_status')]
   for source,dest in specs:subprocess.run(['docker','cp',cid+':'+source,str(out/dest)],check=True,capture_output=True)
   state=json.loads(subprocess.check_output(['docker','inspect',cid]))[0]['State'];assert state['Status']=='created' and state['StartedAt'].startswith('0001-')
  finally:subprocess.run(['docker','rm',cid],check=True,capture_output=True)
  files=[]
  for p in sorted(out.rglob('*')):
   if p.is_symlink():files.append({'relative_path':str(p.relative_to(out)),'type':'symlink','target':os.readlink(p)})
   elif p.is_file():files.append({'relative_path':str(p.relative_to(out)),'type':'file','sha256':sha(p),'size':p.stat().st_size})
  result={'benchmark':b,'source_builder_image_id':image,'source_previous_manifest':r['previous_basecov_build_manifest'],'container_never_started':True,'files':files};(ROOT/(b+'.payload_manifest.json')).write_text(json.dumps(result,indent=2)+'\n');results.append({'benchmark':b,'files':len(files),'source_builder_image_id':image});print(results[-1],flush=True)
 (DATA/'prerequisite_adapters/mbed_proj_payload_inventory.json').write_text(json.dumps(results,indent=2)+'\n')
if __name__=='__main__':main()
