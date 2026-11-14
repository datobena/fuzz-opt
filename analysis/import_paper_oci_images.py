#!/usr/bin/env python3
"""Import unchanged OCI image graphs concurrently into an isolated Docker store."""
import argparse,concurrent.futures,hashlib,io,json,pathlib,re,shutil,subprocess,tarfile,time

def digest(path):
 with pathlib.Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def extract_archive(archive,destination):
 destination.mkdir(parents=True,exist_ok=False)
 z=subprocess.Popen(['zstd','-d','-q','-c',str(archive)],stdout=subprocess.PIPE)
 try:
  with tarfile.open(fileobj=z.stdout,mode='r|') as tar:
   for item in tar:
    if item.isdir():
     if item.name not in ('blobs','blobs/sha256'):raise ValueError('Unexpected archive directory')
     (destination/item.name).mkdir(exist_ok=True);continue
    if not item.isfile() or not (item.name in ('index.json','oci-layout','manifest.json') or re.fullmatch(r'blobs/sha256/[0-9a-f]{64}',item.name)):raise ValueError(f'Unexpected archive member: {item.name}')
    target=destination/item.name;target.parent.mkdir(parents=True,exist_ok=True)
    hasher=hashlib.sha256()
    with target.open('xb') as out:
     source=tar.extractfile(item)
     while True:
      chunk=source.read(1024*1024)
      if not chunk:break
      out.write(chunk);hasher.update(chunk)
    if item.name.startswith('blobs/sha256/') and hasher.hexdigest()!=target.name:
     raise ValueError(f'Extracted blob digest mismatch: {item.name}')
  z.stdout.close()
  if z.wait()!=0:raise RuntimeError('Archive decompression failed')
 except BaseException:
  z.kill();z.wait();raise
 return json.loads((destination/'index.json').read_text())
def graph_paths(root,descriptor):
 found={};pending=[descriptor]
 while pending:
  item=pending.pop();key=item['digest'];assert re.fullmatch(r'sha256:[0-9a-f]{64}',key)
  if key in found:continue
  path=root/'blobs/sha256'/key[7:]
  if not path.is_file():raise ValueError(f'Missing graph blob {key}')
  if path.stat().st_size!=item['size']:raise ValueError(f'Wrong blob size {key}')
  found[key]=path
  if item.get('mediaType','').endswith('+json') or item.get('mediaType')=='application/json':
   data=json.loads(path.read_text())
   if digest(path)!=key[7:]:raise ValueError('OCI metadata digest mismatch')
   pending.extend(data.get('manifests',[]));pending.extend(data.get('layers',[]))
   if isinstance(data.get('config'),dict) and 'digest' in data['config']:pending.append(data['config'])
   if isinstance(data.get('subject'),dict) and 'digest' in data['subject']:pending.append(data['subject'])
 return found

def main():
 p=argparse.ArgumentParser();p.add_argument('--archive',type=pathlib.Path,required=True);p.add_argument('--extract-dir',type=pathlib.Path,required=True);p.add_argument('--source-inspect',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);p.add_argument('--docker-host',default='unix:///tmp/paper-edge-dind/docker.sock');p.add_argument('--workers',type=int,default=8);a=p.parse_args();start=time.monotonic();sources=json.loads(a.source_inspect.read_text());sources=sources if isinstance(sources,list) else [sources];expected={s['Id']:s for s in sources};assert len(expected)==len(sources);catalog=extract_archive(a.archive,a.extract_dir);descriptors={d['digest']:d for d in catalog['manifests']};assert set(expected)==set(descriptors);keys=['Id','Architecture','Os','RootFS','Config'];records=[];logdir=a.extract_dir/'import_logs';logdir.mkdir();cli=['docker','--host',a.docker_host]
 def inspect(image):
  q=subprocess.run([*cli,'image','inspect',image],capture_output=True)
  return json.loads(q.stdout)[0] if q.returncode==0 else None
 def load(image):
  entered=time.monotonic();source=expected[image];existing=inspect(image)
  if existing is not None:
   if any(existing.get(k)!=source.get(k) for k in keys):raise ValueError('Existing image differs from source')
   return {'image_id':image,'status':'already_identical','elapsed_s':round(time.monotonic()-entered,3)}
  descriptor=descriptors[image];paths=graph_paths(a.extract_dir,descriptor);stdout=logdir/(image[7:]+'.stdout');stderr=logdir/(image[7:]+'.stderr')
  with stdout.open('wb') as out,stderr.open('wb') as err:
   child=subprocess.Popen([*cli,'image','load'],stdin=subprocess.PIPE,stdout=out,stderr=err)
   try:
    with tarfile.open(fileobj=child.stdin,mode='w|') as tar:
     layout=(a.extract_dir/'oci-layout').read_bytes();index=json.dumps({'schemaVersion':2,'mediaType':'application/vnd.oci.image.index.v1+json','manifests':[descriptor]},separators=(',',':')).encode()
     for name,data in [('oci-layout',layout),('index.json',index)]:
      entry=tarfile.TarInfo(name);entry.size=len(data);tar.addfile(entry,io.BytesIO(data))
     for key,path in sorted(paths.items()):tar.add(path,arcname='blobs/sha256/'+key[7:],recursive=False)
    child.stdin.close();code=child.wait()
   except BaseException:
    child.stdin.close();child.wait();raise
  if code!=0:raise RuntimeError(f'Docker load failed {image}; see {stderr}')
  target=inspect(image);mismatches=[k for k in keys if target is None or target.get(k)!=source.get(k)]
  if mismatches:raise ValueError(f'Loaded source mismatch {image}: {mismatches}')
  return {'image_id':image,'status':'loaded_identical','compared_fields':keys,'graph_blobs':len(paths),'graph_bytes':sum(v.stat().st_size for v in paths.values()),'stdout':str(stdout),'stderr':str(stderr),'elapsed_s':round(time.monotonic()-entered,3)}
 with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as pool:
  future={pool.submit(load,image):image for image in expected}
  for f in concurrent.futures.as_completed(future):
   try:record=f.result()
   except BaseException as exc:record={'image_id':future[f],'status':'failed','error':f'{type(exc).__name__}: {exc}'}
   records.append(record);print(json.dumps(record),flush=True);a.report.write_text(json.dumps({'archive':str(a.archive),'source_inspect':str(a.source_inspect),'docker_host':a.docker_host,'workers':a.workers,'records':records,'elapsed_s':round(time.monotonic()-start,3),'all_complete':len(records)==len(expected) and all(r['status'] in ('already_identical','loaded_identical') for r in records)},indent=2)+'\n')
 return 0 if all(r['status'] in ('already_identical','loaded_identical') for r in records) else 1
if __name__=='__main__':raise SystemExit(main())
