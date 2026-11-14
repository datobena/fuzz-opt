#!/usr/bin/env python3
"""Recover only missing analysis-driver metadata artifacts, never reference bins."""
import argparse,hashlib,json,shutil,subprocess,uuid
from pathlib import Path
D=['docker','-H','unix:///tmp/paper-edge-dind/docker.sock']
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def recover(out):
 meta=json.load(open(out/'build_metadata.json'));target=out/'analysis_driver.a';stub=out/'analysis_pc_table_init.o';assert sha(stub)==meta['metadata_callback_object_sha256']
 if target.exists():assert sha(target)==meta['augmented_driver_archive_sha256'];return
 name='paper-pctable-driver-proof-'+uuid.uuid4().hex[:12];cid=subprocess.check_output(D+['create','--name',name,'--network','none','--entrypoint','/bin/true',meta['image_id']],text=True).strip()
 try:
  original=out/'original_driver.a';subprocess.run(D+['cp',cid+':/libAFLDriver.a',str(original)],check=True,capture_output=True);assert sha(original)==meta['original_driver_archive_sha256'];shutil.copy2(original,target);subprocess.run(['ar','rcs',str(target),str(stub)],check=True);assert sha(target)==meta['augmented_driver_archive_sha256']
  members={name:hashlib.sha256(subprocess.check_output(['ar','p',str(target),name])).hexdigest() for name in meta['original_driver_members']};assert members==meta['original_driver_members']
  (out/'metadata_stub_disassembly.txt').write_text(subprocess.check_output(['objdump','-d',str(stub)],text=True));state=json.loads(subprocess.check_output(D+['inspect',cid]))[0]['State'];assert state['Status']=='created' and state['StartedAt'].startswith('0001-')
  (out/'driver_reconstruction_proof.json').write_text(json.dumps({'scope':'Metadata-only archive reconstruction; referencebin unchanged','image_id':meta['image_id'],'original_archive_sha256':sha(original),'reconstructed_archive_sha256':sha(target),'matches_build_record':True,'original_members_unchanged':True,'retained_stub_sha256':sha(stub),'original_build_metadata_sha256':sha(out/'build_metadata.json'),'container_never_started':True},indent=2)+'\n');print(out.name,'DRIVER_ARCHIVE_RECOVERY_PASS',flush=True)
 finally:subprocess.run(D+['rm',cid],check=True,capture_output=True)
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--build-root',default='/home/sefcom/bena/paper-edge-sets-20261108/pc_table_replay/builds');a=ap.parse_args()
 for out in sorted(Path(a.build_root).iterdir()):
  if not (out/'build_result.json').exists():continue
  result=json.load(open(out/'build_result.json'))
  if result['status'] in ['built_pending_independent_validation','validated_reference_ready']:recover(out)
if __name__=='__main__':main()
