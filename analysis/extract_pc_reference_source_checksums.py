#!/usr/bin/env python3
"""Bind newly compiled DWARF5 source bytes to archived/cached source catalogs."""
import argparse,collections,concurrent.futures,csv,gzip,hashlib,json,posixpath
from pathlib import Path
from elftools.elf.elffile import ELFFile
REPO=Path(__file__).resolve().parents[1];DATA=REPO/'data/paper/pc_table_replay'
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def text(v):return v.decode(errors='surrogateescape') if isinstance(v,bytes) else str(v)
def atomic_json(p,j):
 tmp=p.with_suffix('.tmp');tmp.write_text(json.dumps(j,indent=2)+'\n');tmp.replace(p)
def extract(args):
 ref,row,out=args;bench=ref['benchmark'];binary=Path(ref['baseline_bin'])/ref['fuzz_target'];assert sha(binary)==ref['new_binary_sha256'];destination=out/(bench+'.json.gz')
 catalog=Path(row['previous_basecov_build_manifest']['path']).parent/'files.tsv';catalog_sha=sha(catalog)
 if destination.exists():
  old=json.load(gzip.open(destination,'rt'))
  if old['new_binary_sha256']==ref['new_binary_sha256'] and old['catalog_files_sha256']==catalog_sha:return old['summary']|{'benchmark':bench,'path':str(destination),'sha256':sha(destination)}
 catalog_rows={posixpath.normpath(r['mapping_path']):r for r in csv.DictReader(catalog.open(),delimiter='\t')};source_root=Path(row['source_root']);prior=Path(row['previous_basecov_build_manifest']['path']).parent
 candidates_cache={};entries=collections.defaultdict(set);no_md5=0;versions=collections.Counter()
 with binary.open('rb') as f:
  elf=ELFFile(f);dwarf=elf.get_dwarf_info()
  for cu in dwarf.iter_CUs():
   line=dwarf.line_program_for_CU(cu)
   if line is None:continue
   header=line.header;version=header.version;versions[version]+=1
   if version<5:no_md5+=len(header.file_entry);continue
   attr=cu.get_top_DIE().attributes.get('DW_AT_comp_dir');comp_dir=text(attr.value) if attr else ''
   dirs=[text(d['DW_LNCT_path']) for d in header.get('directories',[])]
   for record in header.get('file_names',[]):
    filename=text(record['DW_LNCT_path']);directory_index=record.get('DW_LNCT_directory_index',0);directory=dirs[directory_index] if directory_index<len(dirs) else comp_dir
    if not posixpath.isabs(directory):directory=posixpath.join(comp_dir,directory)
    path=posixpath.normpath(filename if posixpath.isabs(filename) else posixpath.join(directory,filename));md5=record.get('DW_LNCT_MD5')
    checksum=bytes(md5).hex() if md5 is not None else None
    if checksum=='00'*16:checksum=None
    entries[(path,checksum)].add(cu.cu_offset)
 def candidates(path):
  if path in candidates_cache:return candidates_cache[path]
  cat=catalog_rows.get(path);possibilities=[]
  if path.startswith('/src/'):
   relative=path[5:];possibilities=[('verified_original_snapshot',source_root/relative),('previous_T01_inproc_build_tree',prior/'inproc/build_tree'/relative),('previous_T01_covreplay_build_tree',prior/'covreplay/build_tree'/relative)]
  found=[];seen=set()
  for role,p in possibilities:
   if not p.is_file():continue
   key=str(p.resolve())
   if key in seen:continue
   seen.add(key);data=p.read_bytes();digest=hashlib.sha256(data).hexdigest();found.append({'role':role,'path':str(p),'sha256':digest,'md5':hashlib.md5(data).hexdigest(),'matches_catalog_sha256':bool(cat and cat.get('sha256')==digest)})
  candidates_cache[path]=found;return found
 rows=[];counts=collections.Counter();perpath=collections.defaultdict(set)
 for (path,md5),cus in sorted(entries.items(),key=lambda x:(x[0][0],x[0][1] or '')):
  poss=[dict(r,matches_compiled_md5=(md5==r['md5'] if md5 else False)) for r in candidates(path)];matched=any(r['matches_compiled_md5'] for r in poss);catalog_match=any(r['matches_compiled_md5'] and r['matches_catalog_sha256'] for r in poss)
  status='matches_catalog_source' if catalog_match else ('matches_available_source_only' if matched else ('missing_compiled_md5' if md5 is None else 'unbound_compiled_source'))
  counts[status]+=1;perpath[path].add(md5);cat=catalog_rows.get(path);rows.append({'file':path,'compiled_md5':md5,'cu_offsets':sorted(cus),'status':status,'catalog_sha256':cat.get('sha256') if cat else None,'catalog_origin':cat.get('origin') if cat else None,'source_candidates':poss})
 conflicts=[p for p,v in perpath.items() if len(v)>1]
 summary={'file_checksum_records':len(rows),'normalized_files':len(perpath),'status_counts':dict(counts),'conflicting_compiled_checksum_paths':conflicts,'dwarf_line_versions':dict(versions),'legacy_file_entries_without_md5':no_md5}
 payload={'schema_version':1,'benchmark':bench,'new_binary_sha256':ref['new_binary_sha256'],'image_id':ref['image_id'],'binary_path':str(binary),'catalog_files_path':str(catalog),'catalog_files_sha256':catalog_sha,'original_source_root':str(source_root),'summary':summary,'rows':rows,'join_rule':'Oldsource extents eligibleonlyifthisframe/CUcompiledMD5 matchesretainedsourcebytes ANDthosebytesSHA256 matchesoldcatalog; unresolved/conflictingpathsunknown. Matchingrawsourcebytesdoesnotreplacepreprocessor/runtimegates.'};destination.parent.mkdir(parents=True,exist_ok=True);temp=destination.with_suffix('.tmp');temp.write_bytes(gzip.compress(json.dumps(payload,sort_keys=True).encode(),mtime=0));temp.replace(destination);print(bench,counts,flush=True);return summary|{'benchmark':bench,'path':str(destination),'sha256':sha(destination)}
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--workers',type=int,default=4);ap.add_argument('--benchmarks',nargs='*');a=ap.parse_args();manifest=json.load(open(DATA/'build_manifest.json'));source={r['benchmark']:r for r in json.load(open(DATA/'source_inventory.json'))['rows']};out=DATA/'compiled_source_checksums';jobs=[(r,source[r['benchmark']],out) for r in manifest['rows'] if r.get('status') in ['built_pending_independent_validation','validated_reference_ready'] and (not a.benchmarks or r['benchmark'] in a.benchmarks)]
 with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:rows=list(pool.map(extract,jobs))
 previous=json.load(open(out/'index.json')) if (out/'index.json').exists() else {'rows':[]};by={r['benchmark']:r for r in previous['rows']};by.update({r['benchmark']:r for r in rows});atomic_json(out/'index.json',{'schema_version':1,'rows':list(by.values()),'producer_sha256':sha(__file__)})
if __name__=='__main__':main()
