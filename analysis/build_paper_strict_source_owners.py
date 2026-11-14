import sys,json,hashlib,re,collections,csv,functools,posixpath
from pathlib import Path
sys.path.insert(0,'/tmp/fold-source-parser');import tree_sitter,tree_sitter_cpp,tree_sitter_c
R=Path('/home/sefcom/asu/project/test/benchmark/analysis/fuzz-opt');D=R/'data/paper/fold_edge_overlap';T=Path('/home/sefcom/claude-manager/tasks/T01-coverage-effects');cpp=tree_sitter.Parser(tree_sitter.Language(tree_sitter_cpp.language()));cparser=tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()));main=json.load(open(D/'deployed_function_manifest.json'));bname='harfbuzz_hb-shape-fuzzer_17863b';exp='online-24h-c1-harfbuzz-20261023-0030';source_index=json.load(open(D/'c1_original_source_index.json'));sources={r['relative_path'].split('/source_tree/src/harfbuzz/',1)[1]:r for r in source_index['files']};index=json.load(open(D/'c1_fold_source_index.json'));diffs=[]
def evidence(p):
 p=Path(p);return {'path':str(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size}
for r in index['files']:
 if r['relative_path'].endswith('cumulative.diff'):
  m=re.search(r'trial_(\d+)/iter_(\d+)/',r['relative_path']);diffs.append({'trial':int(m[1]),'round':int(m[2]),'path':r['local_path'],'sha256':r['sha256']})
final={k:max(x['round'] for x in diffs if x['trial']==k) for k in range(10)}
@functools.lru_cache(None)
def parse(path,lang):
 raw=Path(path).read_bytes();root=(cpp if lang=='cpp' else cparser).parse(raw).root_node;functions=[];stack=[root]
 while stack:
  n=stack.pop();stack.extend(n.children)
  if n.type!='function_definition':continue
  d=n.child_by_field_name('declarator');decl=d;depth=0
  while d is not None and depth<20:
   nex=d.child_by_field_name('declarator')
   if nex is None:break
   d=nex;depth+=1
  name=d.text.decode(errors='replace') if d else 'unknown'
  functions.append({'start':n.start_point.row+1,'end':n.end_point.row+1,'declarator':decl.text.decode(errors='replace') if decl else '', 'name':name,'parse_error':n.has_error,'source_extent_sha256':hashlib.sha256(n.text).hexdigest()})
 return raw.decode().splitlines(),functions

def changed_hunks(path):
 result=[];file=None;h=None
 for line in Path(path).read_text().splitlines():
  if line.startswith('--- '):file=line[4:].strip().removeprefix('a/');continue
  m=re.match(r'@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@',line)
  if m:
   h={'file':file,'old_start':int(m[1]),'old_count':int(m[2] or 1),'old':[],'changes':[]};h['cursor']=h['old_start'];result.append(h);continue
  if not h:continue
  if line.startswith(' '):h['old'].append(line[1:]);h['cursor']+=1
  elif line.startswith('-') and not line.startswith('--- '):h['old'].append(line[1:]);h['changes'].append(('removed',h['cursor']));h['cursor']+=1
  elif line.startswith('+') and not line.startswith('+++ '):h['changes'].append(('insertion',h['cursor']))
 return result

def process(benchmark,experiment,diffs,final,resolve,lang,baseline=None):
 records={};unresolved=[];proofs=[];counts=collections.Counter()
 for diff in diffs:
  trial,round=diff['trial'],diff['round'];diffproof={'benchmark':benchmark,'trial':trial,'round':round,'cumulative_diff':evidence(diff['path']),'is_final_deployed':final.get(trial)==round};proofs.append(diffproof)
  for h in changed_hunks(diff['path']):
   path=resolve(h['file']);counts['hunks']+=1
   if path is None or not Path(path).is_file():unresolved.append({'trial':trial,'round':round,'file':h['file'],'old_start':h['old_start'],'old_count':h['old_count'],'reason':'source unavailable'});continue
   lines,funcs=parse(str(path),lang);start=max(0,h['old_start']-1);matches=lines[start:start+h['old_count']]==h['old'] and len(h['old'])==h['old_count'];counts['preimages_matched']+=matches
   if not matches:unresolved.append({'trial':trial,'round':round,'file':h['file'],'old_start':h['old_start'],'old_count':h['old_count'],'reason':'baseline hunk preimage mismatch'});continue
   for kind,line in sorted(set(h['changes'])):
    owners=[f for f in funcs if f['start']<=line<=f['end'] and (kind!='insertion' or f['start']<=line-1<=f['end'])]
    if not owners:unresolved.append({'trial':trial,'round':round,'file':h['file'],'line':line,'kind':kind,'reason':'no syntax function owner; file-scope/macro/declaration/new helper may be involved'});continue
    owner=min(owners,key=lambda f:f['end']-f['start'])
    if owner['parse_error']:unresolved.append({'trial':trial,'round':round,'file':h['file'],'line':line,'kind':kind,'reason':'syntax owner has parse error'});continue
    if baseline is not None:
     candidates=baseline.get(owner['name'],[])
     if len(candidates)!=1:unresolved.append({'trial':trial,'round':round,'file':h['file'],'line':line,'kind':kind,'reason':'C linkage name has absent or ambiguous baseline owner','source_function_name':owner['name'],'candidate_count':len(candidates)});continue
     bf=candidates[0];relative=posixpath.normpath(bf['file']);a,b=int(bf['start']),int(bf['end']);pgo=bf['pgo_name'];dm=bf['demangled'];mapping='Exact parsed C definition owner + unique exact C linkage name in compiled baseline amalgamation table. No line-offset/nearest-context mapping.'
    else:relative='harfbuzz/'+h['file'];a,b=owner['start'],owner['end'];pgo=owner['name'];dm=owner['name'];mapping='Verified baseline original file line extents from syntax function definition; no linkage-only join.'
    fid='sha256:'+hashlib.sha256(json.dumps([benchmark,relative,a,b,pgo],separators=(',',':')).encode()).hexdigest();r=records.setdefault(fid,{'function_id':fid,'benchmark':benchmark,'experiment':experiment,'file':'/src/'+relative,'source_relative_file':relative,'start':a,'end':b,'pgo_name':pgo,'linkage_name':pgo.rsplit(':',1)[-1],'demangled_name':dm,'final_trials':set(),'any_deployed_trials':set(),'membership_definition':'Strict syntax owner of removed lines or insertion with both neighboring baseline lines inside same owner; every hunk preimage exactly verified. Direct owner only; macro expansion not inferred.','semantic_fold_category':'unknown; edited owner not proof of folded-away callee','mapping_definition':mapping,'source_function_proofs':[],'round_proof_ids':set()});r['any_deployed_trials'].add(trial)
    if final.get(trial)==round:r['final_trials'].add(trial)
    proof={'trial':trial,'round':round,'kind':kind,'baseline_split_file':h['file'],'baseline_split_line':line,'source_function':owner,'source_file':evidence(path),'diff_sha256':diff['sha256'],'exact_hunk_preimage':True};r['source_function_proofs'].append(proof);r['round_proof_ids'].add(f'{benchmark}/trial_{trial:02d}/iter_{round:02d}')
 for r in records.values():
  for k in ['final_trials','any_deployed_trials','round_proof_ids']:r[k]=sorted(r[k])
 return {'benchmark':benchmark,'experiment':experiment,'status':'partial','membership_complete':False,'completeness':'Unresolved file-scope/macros/parser regions remain unknown. Missing function rows are NOT proof that a function was untouched.','counts':dict(counts),'functions':list(records.values()),'unresolved':unresolved,'round_proofs':proofs}
res=process(bname,exp,diffs,final,lambda file:sources[file]['local_path'] if file in sources else None,'cpp');(D/'c1_strict_source_owners.json').write_text(json.dumps(res,indent=2)+'\n');print('C1',len(res['functions']),res['counts'],'unresolved',len(res['unresolved']),flush=True)
# SQLite original split-source ownership, bound to exact unique baseline C names.
benchmark='sqlite3_ossfuzz';b=next(x for x in main['benchmarks'] if x['benchmark']==benchmark);exp=b['experiment'];source=Path(b['source_target_dir'])/'optimized/online/source_tree/src/sqlite3';proofs=[v for k,v in main['round_proofs'].items() if k.startswith(benchmark+'/')];diffs=[{'trial':p['trial'],'round':p['round'],'path':p['cumulative_diff']['path'],'sha256':p['cumulative_diff']['sha256']} for p in proofs];final={k:max(x['round'] for x in diffs if x['trial']==k) for k in range(10) if any(x['trial']==k for x in diffs)};baseline=collections.defaultdict(list)
for f in csv.DictReader(open(T/'results'/exp/'basecov/build/functions_static.tsv'),delimiter='\t'):
 if not f['file'].endswith('bld/sqlite3.c'):continue
 name=f['pgo_name'].removeprefix('sqlite3.c:')
 if re.fullmatch(r'[A-Za-z_]\w*',name):baseline[name].append(f)
res=process(benchmark,exp,diffs,final,lambda file:str(source/file),'c',baseline);res['baseline_function_source']=evidence(T/'results'/exp/'basecov/build/functions_static.tsv');(D/'sqlite_strict_source_owners.json').write_text(json.dumps(res,indent=2)+'\n');print('SQLite',len(res['functions']),res['counts'],'unresolved',len(res['unresolved']),flush=True)

# Keep incomplete membership and C++ name uncertainty explicit in both supplements.
for prefix in ['c1','sqlite']:
 path=D/(prefix+'_strict_source_owners.json');item=json.load(open(path));item['status']='partial';item['membership_complete']=False;item['parser']={'tree_sitter':'0.26.1','grammar':'tree_sitter_cpp0.23.4' if prefix=='c1' else 'tree_sitter_c0.24.2','installation_scope':'isolated /tmp/fold-source-parser'};item['generator']=evidence(__file__)
 for f in item['functions']:
  if prefix=='c1':f['linkage_name']=None;f['name_identity_status']='Syntax declarator token only; not verified C++ linkage/demangled identity. File/extent ownership verified; require separate physical-symbol binding.'
  else:f['name_identity_status']='Exact parsed C definition name bound to unique baseline amalgamation PGO C linkage key.'
 path.write_text(json.dumps(item,indent=2)+'\n')
