import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'analysis'))
import analyze_pc_inline_fold_overlap as m

def fn(name='N::work(int)',**kw):return {'file':'p/lib.hh','source_relative_file':'p/lib.hh','start':10,'end':30,'demangled_name':name,'function_id':'f','any_deployed_trials':[1],'final_trials':[1],**kw}
def frame(name='N::work(int)',**kw):return {'function':name,'file':'/src/p/tests/../lib.hh','source_relative_file':'p/tests/../lib.hh','line':20,**kw}
def bound():return {'status':'bound'}
def run(fr=None,cat=None,ed=None,proof=None):return m.match_frame(fr or frame(),m.frame_index(cat if cat is not None else [fn()]),m.frame_index(ed if ed is not None else [fn()]),proof or bound(),True,set())

def test_exact_header_inline_positive():assert run()['any_positive']
def test_fully_qualified_signature_not_leaf_name():
 assert not run(frame('Other::work(int)'))['any_positive']
 assert not run(frame('N::work(float)'))['any_positive']
def test_unbound_source_cannot_produce_inline_positive():assert not run(proof={'status':'unknown','reason':'hash_mismatch'})['any_positive']
def test_range_mismatch_unknown():assert run(frame(line=31))['status']=='unknown'
def test_any_final_exposures_distinct():
 r=run(ed=[fn(final_trials=[])]);assert r['any_positive'] and not r['final_positive']
def test_source_abi_duplicates_collapse_but_different_ranges_ambiguous():
 assert run(cat=[fn(),fn(function_id='ABI_alias')])['any_positive']
 assert run(cat=[fn(),fn(start=9,end=31)])['status']=='unknown'
def test_no_positive_is_not_an_unchanged_label():
 r=run(ed=[]);assert not r['any_positive'] and r['status']=='bound_no_edited_owner_match'
def test_direct_seed_not_double_counted():
 r=m.combine({'any_class':'edited'},[{'any_positive':True}],'any');assert r['combined_positive'] and not r['additional_inline_positive']
def test_only_genuine_inline_frames_are_inspected():
 class B:
  def bind(self,file):return bound()
 row={'status':'verified','mapping_basis':'certified_native_compiler_pc_table','physical_owner_ambiguous':False,'linkage_name':'physical','pc':'0x110','symbol_aliases':[{'linkage_name':'physical','address':'0x100','size':64}],'inline_frames':[frame()]}
 results,reason=m.inspect_inline_frames(row,m.frame_index([fn()]),m.frame_index([fn()]),B(),True,set());assert results==[] and reason=='no_retained_inline_callee_frames'
 row['inline_frames']=[frame(),{'function':'physical','file':'/src/p/caller.cc','line':50}]
 results,reason=m.inspect_inline_frames(row,m.frame_index([fn()]),m.frame_index([fn()]),B(),True,set());assert len(results)==1 and results[0]['any_positive']
def test_ambiguous_physical_context_blocks_inline_matches():
 class B:
  def bind(self,file):raise AssertionError('must not bind ambiguous context')
 row={'status':'verified','mapping_basis':'certified_native_compiler_pc_table','physical_owner_ambiguous':True,'inline_frames':[frame(),frame()]}
 assert m.inspect_inline_frames(row,{}, {},B(),True,set())[0]==[]

def test_partial_final_exposure_is_unknown_not_unchanged():
 r=m.match_frame(frame(),m.frame_index([fn()]),m.frame_index([fn(final_trials=[])]),bound(),False,set())
 assert r['any_positive'] and not r['final_positive'] and r['final_membership_status']=='unknown_partial_inventory'

def test_unverified_mapping_cannot_produce_inline_positive():
 class B:
  def bind(self,file):raise AssertionError('must not bind unverified PC mapping')
 row={'status':'unverified','mapping_basis':'legacy','inline_frames':[frame(),frame()]}
 assert m.inspect_inline_frames(row,{}, {},B(),True,set())[1]=='unverified_compiler_pc_mapping'
