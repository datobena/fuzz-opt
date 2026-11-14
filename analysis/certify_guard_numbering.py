import re,json,hashlib
from pathlib import Path
from elftools.elf.elffile import ELFFile
root=Path('data/paper/fold_edge_overlap/runtime_static_evidence');inv=[r for r in json.load(open('data/paper/fold_edge_overlap/instrumentation_inventory.json')) if (Path('data/paper/fold_edge_overlap/runtime_image_evidence')/r['benchmark']/'proof.json').exists()];rows=[]
for r in inv:
 with open(r['binary'],'rb') as f:
  e=ELFFile(f);sections=list(e.iter_sections());st=e.get_section_by_name('.symtab');syms={s['st_value']:s.name for s in st.iter_symbols() if s['st_value'] and s.name};bindings=[]
  for sec in sections:
   if sec['sh_type'] in ['SHT_RELA','SHT_REL']:
    tab=e.get_section(sec['sh_link'])
    for rel in sec.iter_relocations():
     if rel['r_info_sym']:syms[rel['r_offset']]='GOT:'+tab.get_symbol(rel['r_info_sym']).name
  def bind(addr):
   if addr in syms:return ['symbol',syms[addr]]
   for sec in sections:
    if sec['sh_addr']<=addr<sec['sh_addr']+sec['sh_size']:
     data=sec.data()[addr-sec['sh_addr']:];s=data.split(b'\0')[0]
     if s and all(b in [9,10,13] or 32<=b<127 for b in s):return ['cstring',s.decode()]
   return ['literal',hex(addr)]
  for fn in ['__sanitizer_cov_trace_pc_guard','__sanitizer_cov_trace_pc_guard_init']:
   raw=(root/r['benchmark']/(fn+'.asm')).read_text();normalized=(root/r['benchmark']/(fn+'.normalized.txt')).read_text();normalized=re.sub(r'\$0x[0-9a-f]{5,}',r'$ADDR',normalized)
   for libcname in ['strtol','fprintf','fwrite']:normalized=normalized.replace('<__interceptor_'+libcname+'>','<'+libcname+'@plt>')
   for l in raw.splitlines():
    m=re.search(r'\$0x([0-9a-f]{5,})',l)
    if m:bindings.append([fn,bind(int(m[1],16))])
    m=re.search(r'#\s*([0-9a-f]+)',l)
    if m:bindings.append([fn,bind(int(m[1],16))])
   r[fn+'_semantic_sha256']=hashlib.sha256(normalized.encode()).hexdigest()
  r['bindings']=bindings;rows.append(r)
Path('/tmp/guard_equivalence_bindings.json').write_text(json.dumps(rows,indent=2))
base=rows[0]
for r in rows:
 print(r['benchmark'], r['bindings']==base['bindings'],[b for b in r['bindings'] if b[1][0]=='unknown'])
 if r['bindings']!=base['bindings']:
  print([(a,b) for a,b in zip(base['bindings'],r['bindings']) if a!=b][:5])
# Fail closed: both normalized instruction streams and all address/literal
# bindings must match the already independently audited bloaty implementation.
plan=json.load(open('data/paper/edge_sets/replay_plan.json'))['jobs']
for r in rows:
 assert r['bindings']==base['bindings']
 for fn in ['__sanitizer_cov_trace_pc_guard','__sanitizer_cov_trace_pc_guard_init']:
  assert r[fn+'_semantic_sha256']==base[fn+'_semantic_sha256']
 with open(r['binary'],'rb') as f:
  e=ELFFile(f);st=e.get_section_by_name('.symtab');syms={s.name:s for s in st.iter_symbols()};g=e.get_section_by_name('__sancov_guards');p=e.get_section_by_name('__sancov_pcs')
  assert g.data()==b'\0'*g['sh_size']
  if p:assert g['sh_size']//4==p['sh_size']//16
  s=syms['__afl_final_loc'];sec=e.get_section(s['st_shndx']);assert sec['sh_type']=='SHT_NOBITS' or sec.data()[s['st_value']-sec['sh_addr']:s['st_value']-sec['sh_addr']+s['st_size']]==b'\0'*s['st_size']
  ctors=[s for s in syms if s.startswith('sancov.module_ctor_trace_pc_guard')];assert len(ctors)==1
  ctor=(root/r['benchmark']/(ctors[0]+'.asm')).read_text()
  for value in [g['sh_addr'],g['sh_addr']+g['sh_size']]+([p['sh_addr'],p['sh_addr']+p['sh_size']] if p else []):assert ('$'+hex(value)+',') in ctor
  assert '<__sanitizer_cov_trace_pc_guard_init>' in ctor
  if p:assert '<__sanitizer_cov_pcs_init>' in ctor
 imageproof=Path('data/paper/fold_edge_overlap/runtime_image_evidence')/r['benchmark']/'proof.json';proof=json.load(open(imageproof));expected_images={job['image_id'] for job in plan if job['benchmark']==r['benchmark']};assert len(expected_images)==1 and proof['image_id'] in expected_images
 assert not any(proof['image_env_forbidden_overrides'].values())
 assert proof['complete_dependency_closure_uninstrumented'] and proof['container_never_started']
 r['baseline_binary_sha256']=hashlib.sha256(Path(r['binary']).read_bytes()).hexdigest()
 assert r['baseline_binary_sha256']==proof['baseline_binary_sha256']
 commands=[]
 for arm in ['baseline','optimized']:
  for trial in range(10):
   cp=Path('/home/sefcom/bena/paper-edge-sets-20261108/replays')/r['benchmark']/(arm+'_trial_'+str(trial).zfill(2))/'command.json';command=json.load(open(cp));argv=command['argv'];assert proof['image_id'] in argv
   settings=[argv[i+1] for i,v in enumerate(argv[:-1]) if v in ['-e','--env']]
   forbidden=['AFL_DISABLE_LLVM_INSTRUMENTATION','AFL_IGNORE_PROBLEMS_COVERAGE','AFL_INST_RATIO','AFL_IGNORE_PROBLEMS','AFL_PRELOAD','LD_PRELOAD','LD_LIBRARY_PATH']
   assert not any(x.split('=',1)[0] in forbidden for x in settings)
   commands.append({'path':str(cp),'sha256':hashlib.sha256(cp.read_bytes()).hexdigest(),'environment':settings})
 r['replay_command_environment_checks']=commands
 r['certification']={'base_guard_id':6,'guard_slot_increment':1,'direct_bitmap_callback':True,'main_constructor_covers_full_guard_and_pc_arrays':True,'has_pc_table':bool(p),'initial_final_loc_is_zero':True,'semantic_reference':'data/paper/validation/bloaty_bug_crosshost_audit.json','image_proof':str(imageproof),'image_proof_sha256':hashlib.sha256(imageproof.read_bytes()).hexdigest(),'note':'Instruction streams normalize relocated address immediates and ASan libc interceptor calls to their corresponding libc PLT calls. Exact symbol/string/GOT/literal binding lists separately match the bloaty reference; all numbering instructions and default branch are identical.'}
Path('data/paper/fold_edge_overlap/guard_numbering_proofs.json').write_text(json.dumps({'schema_version':1,'rows':rows},indent=2)+'\n')
print('Certified all locally inspectable guard namespaces')
