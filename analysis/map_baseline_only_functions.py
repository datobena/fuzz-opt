#!/usr/bin/env python3
"""Static, fail-closed mapping of retained baseline-only AFL IDs.

Only binaries with an explicit runtime-numbering proof are mapped. A PC table
or a guard array alone is insufficient. This does not execute fuzz targets.
"""
import argparse,bisect,gzip,hashlib,json,posixpath,re,struct,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile

def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(1048576),b''):h.update(b)
    return h.hexdigest()

def symbolize(binary,pcs):
    raw=subprocess.check_output(['llvm-addr2line-18','-a','-f','-i','-C','-e',str(binary)],input=''.join(hex(p)+'\n' for p in pcs),text=True)
    result={};pc=None;lines=[]
    def commit():
        if pc is None:return
        frames=[]
        for fn,loc in zip(lines[::2],lines[1::2]):
            m=re.match(r'^(.*):(\d+)(?::\d+)?(?: \(discriminator \d+\))?$',loc)
            file=posixpath.normpath(m[1]) if m else loc
            frames.append({'function':fn,'file':file,'line':int(m[2]) if m else None,'source_relative_file':file[5:] if file.startswith('/src/') else None})
        result[pc]=frames
    for line in raw.splitlines():
        if re.fullmatch(r'0x[0-9a-fA-F]+',line):commit();pc=int(line,16);lines=[]
        else:lines.append(line)
    commit();return result,raw

def bloaty_map(binary,ids,out):
    proof=Path('data/paper/fold_edge_overlap/bug_guard_numbering_proofs.json');proofs=json.loads(proof.read_text())['rows'];matches=[r for r in proofs if r['binary']==str(binary)];assert len(matches)==1
    g=matches[0];assert sha(binary)==g['baseline_binary_sha256']
    assert g['certification']['base_guard_id']==6 and g['certification']['guard_slot_increment']==1 and g['certification']['direct_bitmap_callback']
    image=json.load(open(g['certification']['image_proof']));assert image['complete_dependency_closure_uninstrumented'] and image['container_never_started']
    with open(binary,'rb') as f:
        elf=ELFFile(f);guards=elf.get_section_by_name('__sancov_guards');pcs=elf.get_section_by_name('__sancov_pcs');data=pcs.data();assert guards.data()==b'\0'*guards['sh_size'];assert guards['sh_size']//4==len(data)//16
        syms=sorted((s['st_value'],s['st_size'],s.name) for s in elf.get_section_by_name('.symtab').iter_symbols() if s['st_info']['type']=='STT_FUNC' and s['st_size'])
        guardstart=guards['sh_addr']
    starts=[s[0] for s in syms];lookup={};base=[]
    checks={}; snippets={}; pc_to_guard={}
    for edge in ids:
        slot=edge-6
        if 0<=slot<len(data)//16:
            pc=struct.unpack_from('<Q',data,slot*16)[0];pc_to_guard[pc]=guardstart+4*slot
    wanted_pcs=sorted(pc_to_guard)
    guard_to_pc={v:k for k,v in pc_to_guard.items()}
    proc=subprocess.Popen(['objdump','-d',str(binary)],stdout=subprocess.PIPE,text=True)
    for instruction in proc.stdout:
        m=re.match(r'^\s*([0-9a-f]+):',instruction)
        if not m:continue
        addr=int(m[1],16);idx=bisect.bisect_right(wanted_pcs,addr)-1
        if idx<0:continue
        pc=wanted_pcs[idx]
        if addr<pc+128:snippets.setdefault(pc,[]).append(instruction)
        ref=re.search(r'#\s*([0-9a-f]+)\b',instruction)
        if ref and int(ref[1],16) in guard_to_pc:
            targetpc=guard_to_pc[int(ref[1],16)]
            owner_i=bisect.bisect_right(starts,targetpc)-1
            if owner_i>=0 and syms[owner_i][0]<=addr<syms[owner_i][0]+syms[owner_i][1]:
                checks[targetpc]=True
                snippets.setdefault(targetpc,[]).append('# Exact guard reference within the PC owner function:\n'+instruction)
    assert proc.wait()==0

    for edge in ids:
        slot=edge-6
        if not 0<=slot<len(data)//16:base.append({'edge_id':edge,'status':'unmapped_runtime_bookkeeping'});continue
        pc,flags=struct.unpack_from('<QQ',data,slot*16);guard=guardstart+4*slot
        # PC-table association is checked against actual machine-code guard reference.
        asm=''.join(snippets.get(pc,[]))
        check=checks.get(pc,False)
        (out/(str(edge)+'.asm')).write_text(asm)
        i=bisect.bisect_right(starts,pc)-1;owner=syms[i] if i>=0 and pc<syms[i][0]+syms[i][1] else None
        lookup[pc]=edge
        base.append({'edge_id':edge,'status':'verified' if check else 'unmapped_guard_reference_not_verified','guard_slot':slot,'guard_address':hex(guard),'pc':hex(pc),'pc_flags':flags,'linkage_name':owner[2] if owner else None,'mapping_evidence':{'numbering_proof':str(proof),'numbering_proof_sha256':sha(proof),'id_equals_guard_slot_plus':6,'direct_bitmap_callback':True,'guard_reference_verified':check,'instruction_evidence':str(out/(str(edge)+'.asm'))}})
    frames,raw=symbolize(binary,list(lookup));(out/'llvm_frames.txt').write_text(raw)
    for r in base:
        if 'pc' not in r:continue
        r['inline_frames']=frames[int(r['pc'],16)];outer=r['inline_frames'][-1] if r['inline_frames'] else {};r.update({'file':outer.get('file'),'source_relative_file':outer.get('source_relative_file'),'line':outer.get('line'),'demangled_name':outer.get('function')})
    return base

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--inventory',default='data/paper/fold_edge_overlap/instrumentation_inventory.json');ap.add_argument('--out-dir',default='data/paper/fold_edge_overlap');ap.add_argument('--baseline-union',action='store_true');args=ap.parse_args();out=Path(args.out_dir);out.mkdir(parents=True,exist_ok=True)
    inv=json.load(open(args.inventory));certified={r['benchmark'] for r in json.load(open('data/paper/fold_edge_overlap/bug_guard_numbering_proofs.json'))['rows']};summary=json.load(open('data/paper/edge_sets/results/exclusive_edge_summary.json'));by={r['benchmark']:r for r in inv};rows=[];cohorts=[]
    for item in summary['benchmarks']:
        bench=item['benchmark'];i=by[bench];binary=Path(i['binary']);digest=sha(binary);assert digest==item['baseline_binary_sha256'],bench
        if args.baseline_union and bench not in certified:continue
        ids=json.load(gzip.open(item['sets']['baseline_union' if args.baseline_union else 'baseline_only']['path'],'rt'))
        if bench in certified:
            evidence=out/(bench+('_guard_evidence_union' if args.baseline_union else '_guard_evidence'));evidence.mkdir(exist_ok=True);rr=bloaty_map(binary,ids,evidence)
        else:rr=[{'edge_id':e,'status':'unverified_runtime_numbering','mapping_evidence':{'reason':'Guard arrays/PC tables establish static slots only; original-image environment, dependency closure, direct bitmap callback and constructor/init numbering proof not yet certified for this namespace.'}} for e in ids]
        for r in rr:r.update({'benchmark':bench,'baseline_binary_sha256':digest})
        rows.extend(rr);i.update({'baseline_binary_sha256':digest,'baseline_only_count':item['sets']['baseline_only']['count'],'static_route':'pc_table_and_guard_reference' if i['pcs'] else 'guard_reference_disassembly','runtime_numbering_certified':bench in certified,'verified_count':sum(r['status']=='verified' for r in rr),'unmapped_or_unverified_count':sum(r['status']!='verified' for r in rr)});cohorts.append(i)
    result={'schema_version':1,'scope':'baseline_union' if args.baseline_union else 'baseline_only','edge_semantics':'AFL direct PCGUARD bitmap IDs, not asserted literal CFG edge transitions','source_summary_sha256':sha('data/paper/edge_sets/results/exclusive_edge_summary.json'),'producer_sha256':sha(__file__),'symbolizer':'llvm-addr2line-18','rows':rows}
    filename='baseline_union_edge_functions.json' if args.baseline_union else 'baseline_only_edge_functions.json';(out/filename).write_text(json.dumps(result,indent=2)+'\n')
    if not args.baseline_union:
        inventory={'schema_version':1,'local_only':True,'target_execution':False,'counts':{'binary_available':28,'pcguard_array':28,'single_constructor':28,'pc_tables':6,'without_pc_table':22,'runtime_numbering_verified':len(certified)},'benchmarks':cohorts,'limits':['All28 have PCGUARD sections, callback symbols and one constructor; this alone is not an exact runtime-ID inverse.','All six BUG binaries have certified original-image environments, uninstrumented dependency closures, matching constructor/init numbering and direct callback proofs.','Unverified IDs remain explicit; no name-only fold matching and no causal attribution.','Six bug PC tables allow direct slot-PC lookup after numbering certification. Coverage22 require static guard-reference disassembly; reused T01 slot inventories must first match binary SHA.']};(out/'mapping_feasibility.json').write_text(json.dumps(inventory,indent=2)+'\n')
        lines=['# Baseline edge-ID mapping feasibility','','All 28 retained baseline binaries are available locally, have debug information, PCGUARD arrays and a single PCGUARD constructor. All six bug binaries have matching PC tables; the 22 coverage binaries need disassembly of guard references. No target was executed.','','All six bug binaries now have certified runtime numbering: their initializer/callback instruction streams and address bindings match the independently audited bloaty implementation; constructor ranges, initial state, all20 replay command environments and each original-image dependency closure are checked separately. This establishes ID = guard slot + 6. PC-table entries are checked against actual guard-address references within their ELF owner functions and symbolized with LLVM18, preserving inline frames. Coverage namespaces remain explicitly unverified; applying +6 globally would manufacture precision.','','| Benchmark | Guard slots | PC table | Baseline-only IDs | Verified | Unverified/unmapped |','|---|---:|---:|---:|---:|---:|']
        lines += [f"| {i['benchmark']} | {i['guards']} | {i['pcs']} | {i['baseline_only_count']} | {i['verified_count']} | {i['unmapped_or_unverified_count']} |" for i in cohorts]
        lines += ['','Next steps: certify original runtime numbering/configuration for each namespace, grouping equivalent init/callback implementations but separately checking constructor ranges, images and dependency modules. Reuse T01 static slot-owner maps after binary-SHA binding. Extract remaining slot PCs from PC tables or guard-reference instructions, preserve ambiguous ownership and symbolize inline stacks. Join only normalized baseline file/line extents to deployed changed-function records. Mapping a missing edge into changed code is descriptive overlap, not proof of causation.']
        (out/'mapping_feasibility.md').write_text('\n'.join(lines)+'\n')
    print(json.dumps({'rows':len(rows),'verified':sum(r['status']=='verified' for r in rows),'output':str(out/filename)}))
if __name__=='__main__':main()
