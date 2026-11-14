import importlib.util,sys
from pathlib import Path
import pytest
p=Path(__file__).resolve().parents[1]/'analysis/analyze_pc_table_fold_overlap.py';spec=importlib.util.spec_from_file_location('new_overlap',p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
SHA='a'*64;MD5='b'*32

def fn(name='work',start=10,end=30,**kwargs):
 return {'file':'p/lib.h','source_relative_file':'p/lib.h','start':start,'end':end,'pgo_name':'tu.c:'+name,'linkage_name':name,'function_id':name,'any_deployed_trials':[1],'final_trials':[1],**kwargs}
def row(**kwargs):
 return {'status':'verified','physical_owner_ambiguous':False,'linkage_name':'work','pc':'0x110','symbol_aliases':[{'linkage_name':'work','address':'0x100','size':64}],'file':'/src/p/tests/../lib.h','source_relative_file':'p/tests/../lib.h','line':20,**kwargs}
def checksum(value=MD5,candidate_sha=SHA):return {'compiled_md5':value,'source_candidates':[{'path':'/original/lib.h','sha256':candidate_sha,'md5':MD5}]}
def capture(value=SHA):return {'source_path':'/actual/lib.h','sha256':value,'source_kind':'retained_actual_source'}
def bound():return {'status':'bound','method':'test_bound_identity'}
def classify(r=None,edits=None,complete=True,catalog=None,proof=None):
 return m.classify_owner(r or row(),catalog if catalog is not None else [fn()],edits if edits is not None else [fn()],proof or bound(),complete,set())

def test_header_parent_path_normalization_and_exact_identity():
 result=classify();assert result['any_class']=='edited' and result['source_definition']['file']=='p/lib.h'
def test_compiled_checksum_primary_and_catalog_hash_required():
 assert m.resolve_source('/src/p/lib.h',SHA,[checksum()],[])['method']=='compiled_dwarf_md5_and_old_catalog_sha256'
 assert m.resolve_source('/src/p/lib.h',None,[checksum()],[])['status']=='unknown'
def test_capture_only_for_missing_md5():
 assert m.resolve_source('/src/p/lib.h',SHA,[checksum(None)],[capture()])['status']=='bound'
 assert m.resolve_source('/src/p/lib.h',SHA,[],[capture()])['status']=='unknown'
def test_mismatch_cannot_be_overridden_by_capture():
 assert m.resolve_source('/src/p/lib.h',SHA,[checksum(candidate_sha='c'*64)],[capture()])['status']=='unknown'
def test_conflicting_and_mixed_cu_checksums_unknown():
 assert m.resolve_source('/src/p/lib.h',SHA,[checksum(),checksum('c'*32)],[capture()])['status']=='unknown'
 assert m.resolve_source('/src/p/lib.h',SHA,[checksum(),checksum(None)],[capture()])['status']=='unknown'
def test_ambiguous_owner_never_inherits_edit_label():
 assert classify(row(physical_owner_ambiguous=True))['any_class']=='unknown'
def test_symbol_or_range_mismatch_unknown_not_unchanged():
 assert classify(row(linkage_name='different'))['any_class']=='unknown'
 assert classify(row(line=31))['any_class']=='unknown'
def test_known_empty_complete_edit_inventory_is_unchanged():
 assert classify(edits=[],complete=True)['any_class']=='unchanged'
def test_partial_sqlite_nonmatch_unknown_but_positive_allowed():
 assert classify(edits=[],complete=False)['any_class']=='unknown'
 assert classify(complete=False)['any_class']=='edited'
def test_partial_final_negative_not_unchanged():
 result=classify(edits=[fn(final_trials=[])],complete=False)
 assert result['any_class']=='edited' and result['final_class']=='unknown'
def test_any_and_final_distinct_exposures():
 result=classify(edits=[fn(final_trials=[])],complete=True)
 assert result['any_class']=='edited' and result['final_class']=='unchanged'
def test_old_edited_definition_wrong_range_is_unknown():
 assert classify(edits=[fn(start=40,end=60)])['any_class']=='unknown'
def test_ambiguous_old_catalog_source_owner_unknown():
 assert classify(catalog=[fn(),fn(start=9,end=31)])['any_class']=='unknown'
def test_indexed_and_list_policy_equivalent():
 assert m.classify_owner(row(),m.index_functions([fn()]),m.index_functions([fn()]),bound(),True,set())==classify()
def test_captured_source_conflict_unknown():
 assert m.resolve_source('/src/p/lib.h',SHA,[checksum(None)],[capture(),capture('d'*64)])['status']=='unknown'

def test_capture_binding_must_derive_from_actual_manifest(tmp_path):
 root=tmp_path/'original';build=tmp_path/'build'
 raw={'input_entries':[{'path':'p/lib.h','status':'unchanged','original_sha256':SHA,'postbuild_sha256':SHA}],'retained_changed_generated_sources':[]}
 binding={'file':'/src/p/lib.h','sha256':SHA,'source_kind':'unchanged_archived_regular_file','source_path':str(root/'p/lib.h')}
 assert m.validate_capture_bindings(raw,[binding],root,build)==[binding]
 with pytest.raises(ValueError):m.validate_capture_bindings(raw,[dict(binding,sha256='c'*64)],root,build)
 with pytest.raises(ValueError):m.validate_capture_bindings(raw,[dict(binding,source_path=str(root/'p/wrong.h'))],root,build)

def test_generated_capture_binding_requires_retained_copy(tmp_path):
 raw={'input_entries':[],'retained_changed_generated_sources':[{'path':'p/generated.c','status':'generated_or_image_dependency','sha256':SHA,'retained_path':'/evidence/build_source_snapshot/p/generated.c'}]}
 binding={'file':'/src/p/generated.c','sha256':SHA,'source_kind':'generated_or_image_dependency','source_path':str(tmp_path/'build_source_snapshot/p/generated.c')}
 assert m.validate_capture_bindings(raw,[binding],tmp_path/'original',tmp_path)==[binding]
 with pytest.raises(ValueError):m.validate_capture_bindings(dict(raw,retained_changed_generated_sources=[]),[binding],tmp_path/'original',tmp_path)

def test_harness_inference_does_not_exclude_header_defined_library_functions():
 rows=[{'inline_frames':[{'function':'library_inline','file':'/src/p/lib.h'},{'function':'LLVMFuzzerTestOneInput','file':'/src/p/tests/fuzz.c'}]}]
 assert m.inferred_harness_files(rows)=={'p/tests/fuzz.c'}

def test_contradictory_path_fields_unknown():
 assert classify(row(source_relative_file='p/other.h'))['any_class']=='unknown'

def test_qualified_linkage_is_not_stripped_as_profile_filename():
 assert m.linkage({'linkage_name':'Class::method'})=='Class::method'
 assert m.linkage({'pgo_name':'file.c:work'})=='work'

def test_source_report_cannot_substitute_historical_binary(tmp_path):
 catalog=tmp_path/'files.tsv';catalog.write_text('mapping_path\tsha256\n')
 with pytest.raises(ValueError,match='another reference binary'):
  m.Binder('example','new-reference',{'benchmark':'example','new_binary_sha256':'historical-binary'},None,catalog)

def test_alias_array_cannot_be_overridden_by_false_ambiguity_flag():
 aliases=[{'linkage_name':'work','address':'0x100','size':64},{'linkage_name':'alias','address':'0x100','size':64}]
 assert classify(row(symbol_aliases=aliases,physical_owner_ambiguous=False))['any_class']=='unknown'
 assert classify(row(symbol_aliases=[]))['any_class']=='unknown'

def test_pc_outside_claimed_owner_unknown():
 assert classify(row(pc='0x200'))['any_class']=='unknown'
