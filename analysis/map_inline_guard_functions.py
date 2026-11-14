#!/usr/bin/env python3
"""Conservative static inline-PCGUARD bitmap-ID to function mapping.

Requires a separately certified runtime numbering namespace. For each mapped
site, validates guard-ID load and direct byte bitmap access in a short straight
line sequence, with bitmap base tied to __afl_area_ptr in the same local straight-line chain.
Hoisted register state and register-copy origin propagation are not accepted.
"""
import bisect,gzip,hashlib,json,re,subprocess
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from elftools.elf.elffile import ELFFile
from map_baseline_only_functions import sha,symbolize
ROOT=Path('data/paper/fold_edge_overlap')
GP64={'rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp'}|{'r'+str(i) for i in range(8,16)}
GP32={'eax','ebx','ecx','edx','esi','edi','ebp','esp'}|{'r'+str(i)+'d' for i in range(8,16)}
def canonical(reg):
 reg=reg.strip('%');alias={'eax':'rax','ax':'rax','al':'rax','ah':'rax','ebx':'rbx','bx':'rbx','bl':'rbx','bh':'rbx','ecx':'rcx','cx':'rcx','cl':'rcx','ch':'rcx','edx':'rdx','dx':'rdx','dl':'rdx','dh':'rdx','esi':'rsi','si':'rsi','sil':'rsi','edi':'rdi','di':'rdi','dil':'rdi','ebp':'rbp','bp':'rbp','bpl':'rbp','esp':'rsp','sp':'rsp','spl':'rsp'}
 return alias.get(reg,re.sub(r'^(r\d+)[bwd]$',r'\1',reg))
def dest(asm):
 # Reads/branches/store operands do not define a register.
 if re.match(r'^(?:cmp|test|j|call|push|nop|ret)',asm):return None
 m=re.search(r'(?:,|\s)\s*%([a-z0-9]+)\s*$',asm.split('#')[0]);return canonical(m[1]) if m else None

def map_function(insns,wanted,area):
 """Prove only local straight-line guard/index chains; no hoisted state."""
 refs=[]
 for i,(addr,asm) in enumerate(insns):
  ref=re.search(r'#\s*([0-9a-f]+)',asm)
  if not ref or int(ref[1],16) not in wanted:continue
  edge=wanted[int(ref[1],16)];d=dest(asm)
  rawdest=re.search(r',\s*%([a-z0-9]+)\s*$',asm.split('#')[0]);guardop=asm.split()[0]
  guardwidth=bool(rawdest and ((guardop in {'mov','movl'} and rawdest[1] in GP32) or (guardop in {'movslq','movsxd'} and rawdest[1] in GP64)))
  if not guardwidth or not d or '(%rip)' not in asm or re.search(r'%[a-z]{2}:',asm):
   refs.append((edge,addr,False,[(addr,asm)]));continue
  registers={d:'guard_id'};counter_values={};success=False;evidence=[(addr,asm)]
  for k in range(i+1,min(i+15,len(insns))):
   a,t=insns[k];evidence.append((a,t));mnemonic=t.split()[0]
   # Unsupported instructions include implicit/multiple/partial register writes.
   # No branch, call, exchange, multiplication, pop, or prior hoisted state is
   # used to establish an origin. This is a deliberately small proof language.
   if re.search(r'%[a-z]{2}:',t):break
   if mnemonic not in {'mov','movb','movq','movl','movabs','movabsq','movslq','lea','leaq','add','addb','adc','incb','nop','nopl','nopw'}:break
   counter_read=None
   accesses=re.finditer(r'(?<![a-zA-Z0-9_])([+-]?(?:0x[0-9a-f]+|[0-9]+))?\(%([a-z0-9]+),%([a-z0-9]+)(?:,1)?\)',t)
   for access in accesses:
    displacement,base,index=access.groups()
    if displacement is not None and int(displacement,0)!=0:continue
    if '%fs:' in t or '%gs:' in t:continue
    if base in GP64 and index in GP64 and registers.get(base)=='bitmap_base' and registers.get(index)=='guard_id':
     byte_store=re.match(r'movb?\s+%(?:[abcd][lh]|[sd]il|[bs]pl|r[0-9]+b),\s*[^#]*\(',t)
     if mnemonic=='incb' or (mnemonic=='addb' and re.match(r'addb\s+\$(?:0x)?1,',t)):success=True
     if byte_store:
      source=re.match(r'movb?\s+%([a-z0-9]+),',t)
      if source and counter_values.get(source[1])=='incremented':success=True
     read=re.match(r'movb?\s+[^#]*\),%([a-z0-9]+)\s*(?:#.*)?$',t.replace(' ',''))
     # Preserve normal AT&T spacing while requiring an8-bit destination.
     read=re.search(r'\),\s*%([a-z0-9]+)\s*(?:#.*)?$',t)
     if mnemonic in {'mov','movb'} and read and re.fullmatch(r'(?:[abcd][lh]|[sd]il|[bs]pl|r[0-9]+b)',read[1]):counter_read=read[1]
   if success:break
   outreg=dest(t)
   if outreg:
    rawout=re.search(r'(?:,|\s)\s*%([a-z0-9]+)\s*$',t.split('#')[0]);rawout=rawout[1] if rawout else None
    previous_counter=counter_values.get(rawout)
    counter_values={reg:phase for reg,phase in counter_values.items() if canonical(reg)!=outreg}
    if counter_read==rawout:counter_values[rawout]='loaded'
    elif previous_counter=='loaded' and re.match(r'(?:add|addb)\s+\$(?:0x)?1,\s*%(?:[abcd][lh]|[sd]il|[bs]pl|r[0-9]+b)\s*$',t):counter_values[rawout]='incremented'
    elif previous_counter=='loaded' and re.match(r'incb\s+%',t):counter_values[rawout]='incremented'
    elif previous_counter=='incremented' and re.match(r'adc\s+\$(?:0x)?0,\s*%',t):counter_values[rawout]='incremented'
    kind=None;comment=re.search(r'#\s*([0-9a-f]+)',t);imm=re.search(r'\$0x([0-9a-f]+),',t)
    # A pointer origin requires a full64-bit destination and explicit MOV/LEA;
    # comments on arithmetic operands cannot establish a pointer load.
    ptrdest=re.search(r',\s*%([a-z0-9]+)\s*$',t.split('#')[0]);width64=bool(ptrdest and ptrdest[1] in GP64)
    ptrmov=mnemonic in {'mov','movq','movabs','movabsq'} and width64
    if comment and int(comment[1],16)==area:
     if mnemonic in {'lea','leaq'} and width64 and '(%rip)' in t:kind='area_addr'
     elif ptrmov and '(%rip)' in t:kind='bitmap_base'
    elif imm and int(imm[1],16)==area and ptrmov:kind='area_addr'
    elif ptrmov:
     source=re.match(r'mov(?:q)?\s+(?:0x0)?\(%([a-z0-9]+)\),',t)
     if source and source[1] in GP64 and registers.get(source[1])=='area_addr':kind='bitmap_base'
    # Register copies deliberately do not propagate origins: partial-register
    # copies can destroy IDs, and unsupported operations fail before this point.
    if kind:registers[outreg]=kind
    else:registers.pop(outreg,None)
  refs.append((edge,addr,success,evidence))
 return refs

def map_binary(proof,ids,out):
 binary=Path(proof['binary']);assert sha(binary)==proof['baseline_binary_sha256'];assert proof['certification']['base_guard_id']==6
 with binary.open('rb') as f:
  elf=ELFFile(f);g=elf.get_section_by_name('__sancov_guards');symbols=list(elf.get_section_by_name('.symtab').iter_symbols());area=next(s['st_value'] for s in symbols if s.name=='__afl_area_ptr');guard=g['sh_addr'];n=g['sh_size']//4
  funcs=sorted((s['st_value'],s['st_size'],s.name) for s in symbols if s['st_info']['type']=='STT_FUNC' and s['st_size']);starts=[s[0] for s in funcs]
 wanted={guard+4*(e-6):e for e in ids if 0<=e-6<n};references={};current=[];owner=None
 proc=subprocess.Popen(['objdump','-d','--no-show-raw-insn',str(binary)],stdout=subprocess.PIPE,text=True)
 def commit():
  if not current or owner is None:return
  for edge,pc,ok,evidence in map_function(current,wanted,area):references.setdefault(edge,[]).append({'pc':pc,'owner':owner,'ok':ok,'asm':evidence})
 for line in proc.stdout:
  m=re.match(r'^\s*([0-9a-f]+):\s*(.*)',line)
  if not m:continue
  pc=int(m[1],16);i=bisect.bisect_right(starts,pc)-1;new=funcs[i] if i>=0 and pc<funcs[i][0]+funcs[i][1] else None
  if new!=owner:commit();current=[];owner=new
  current.append((pc,m[2]))
 commit();assert proc.wait()==0
 rows=[];pcs=[];evidences={}
 for edge in ids:
  refs=references.get(edge,[]);owners={x['owner'][2] for x in refs};valid=[x for x in refs if x['ok']];r={'benchmark':proof['benchmark'],'baseline_binary_sha256':proof['baseline_binary_sha256'],'edge_id':edge,'guard_slot':edge-6,'guard_address':hex(guard+4*(edge-6)),'status':'unmapped_guard_reference_not_found'}
  if refs:r['status']='unmapped_inline_bitmap_dataflow'
  if len(owners)>1:r['status']='ambiguous_multiple_guard_owners'
  elif valid:
   x=valid[0];r.update({'status':'verified','pc':hex(x['pc']),'linkage_name':x['owner'][2],'mapping_evidence':{'numbering_proof':'data/paper/fold_edge_overlap/guard_numbering_proofs.json','numbering_proof_sha256':sha(ROOT/'guard_numbering_proofs.json'),'direct_inline_bitmap_index_verified':True,'pc_semantics':'instruction loading this guard ID; function ownership exact, source location describes that instrumentation site','instruction_evidence':str(out),'instruction_evidence_key':str(edge)}});evidences[str(edge)]=valid;pcs.append(x['pc'])
  rows.append(r)
 frames,raw=symbolize(binary,sorted(set(pcs)));out.parent.mkdir(exist_ok=True);out.write_text(json.dumps(evidences,indent=2)+'\n');out.with_suffix('.llvm.txt').write_text(raw)
 for r in rows:
  if r['status']!='verified':continue
  r['inline_frames']=frames[int(r['pc'],16)];outer=r['inline_frames'][-1] if r['inline_frames'] else{};r.update({'file':outer.get('file'),'source_relative_file':outer.get('source_relative_file'),'line':outer.get('line'),'demangled_name':outer.get('function')})
 return rows

def map_job(args):
 p,union,out=args
 return p['benchmark'],map_binary(p,union,out)

def main():
 summary=json.load(open('data/paper/edge_sets/results/exclusive_edge_summary.json'));by={r['benchmark']:r for r in summary['benchmarks']};proofs=json.load(open(ROOT/'guard_numbering_proofs.json'))['rows'];new={False:[],True:[]}
 jobs=[];onlysets={}
 for p in proofs:
  if p['certification']['has_pc_table']:continue
  b=p['benchmark'];item=by[b];assert p['baseline_binary_sha256']==item['baseline_binary_sha256'];union=json.load(gzip.open(item['sets']['baseline_union']['path'],'rt'));onlysets[b]=set(json.load(gzip.open(item['sets']['baseline_only']['path'],'rt')));jobs.append((p,union,ROOT/'inline_guard_evidence'/(b+'.json')))
 with ProcessPoolExecutor(max_workers=8) as pool:
  for b,rr in pool.map(map_job,jobs):
   new[True]+=rr;new[False]+=[r for r in rr if r['edge_id'] in onlysets[b]];print(b,len(rr),sum(r['status']=='verified' for r in rr),flush=True)
 for full,rows in new.items():
  name='baseline_union_edge_functions.json' if full else 'baseline_only_edge_functions.json';path=ROOT/name;j=json.load(open(path));names={r['benchmark'] for r in rows};j['rows']=[r for r in j['rows'] if r['benchmark'] not in names]+rows;j['additional_inline_producer_sha256']=sha(__file__);temp=path.with_suffix('.tmp');temp.write_text(json.dumps(j,indent=2)+'\n');temp.replace(path)
if __name__=='__main__':main()
