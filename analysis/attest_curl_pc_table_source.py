"""Compare historical/rebuilt dependency-file DWARF5 source checksums."""
import argparse,collections,hashlib,json,posixpath
from pathlib import Path
from elftools.elf.elffile import ELFFile

def files(binary):
 result=collections.defaultdict(set)
 with binary.open('rb') as stream:
  dwarf=ELFFile(stream).get_dwarf_info()
  for cu in dwarf.iter_CUs():
   lp=dwarf.line_program_for_CU(cu)
   if not lp or lp.header.version<5:continue
   attr=cu.get_top_DIE().attributes.get('DW_AT_comp_dir');cd=attr.value.decode() if attr else '';dirs=lp.header.include_directory
   for entry in lp.header.file_names:
    name=entry['DW_LNCT_path'].decode();di=entry.get('DW_LNCT_directory_index',0);directory=dirs[di].decode() if di<len(dirs) else cd;path=posixpath.normpath(name if name.startswith('/') else posixpath.join(directory if directory.startswith('/') else posixpath.join(cd,directory),name));md5=entry.get('DW_LNCT_MD5')
    if md5 is not None and path.startswith(('/src/openssl/','/src/nghttp2/')):result[path].add(bytes(md5).hex())
 return result

def main():
 p=argparse.ArgumentParser();p.add_argument('historical',type=Path);p.add_argument('rebuilt',type=Path);p.add_argument('output',type=Path);a=p.parse_args();old,new=files(a.historical),files(a.rebuilt);rows=[]
 for path,checksums in sorted(old.items()):
  actual=new.get(path,set());status='match' if checksums==actual else ('absent_in_rebuilt_debug' if not actual else 'different_source_checksums');rows.append({'path':path,'historical_md5':sorted(checksums),'rebuilt_md5':sorted(actual),'status':status})
 report={'historical_binary':str(a.historical),'historical_sha256':hashlib.sha256(a.historical.read_bytes()).hexdigest(),'rebuilt_binary':str(a.rebuilt),'rebuilt_sha256':hashlib.sha256(a.rebuilt.read_bytes()).hexdigest(),'scope':'Dependency source identity evidence from compiler DWARF5 checksums; no edge-ID namespace comparison. Missing debug entries remain unknown.','counts':dict(collections.Counter(r['status'] for r in rows)),'rows':rows};a.output.write_text(json.dumps(report,indent=2)+'\n');print(report['counts'])
if __name__=='__main__':main()
