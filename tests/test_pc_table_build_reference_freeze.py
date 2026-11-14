import importlib.util,json,hashlib
from pathlib import Path
import pytest
MODULE_PATH=Path(__file__).resolve().parents[1]/'analysis/build_pc_table_references.py'
spec=importlib.util.spec_from_file_location('pcbuild',MODULE_PATH);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def frozen(tmp_path):
 out=tmp_path/'builds'/'example';(out/'bin').mkdir(parents=True);binary=out/'bin'/'fuzzer';binary.write_bytes(b'accepted-reference')
 result={'benchmark':'example','status':'built_pending_independent_validation','baseline_bin':str(out/'bin'),'fuzz_target':'fuzzer','new_binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'image_id':'sha256:original'}
 (out/'build_result.json').write_text(json.dumps(result));return out,binary,result

def test_reuses_frozen_reference_without_running_docker(tmp_path,monkeypatch):
 out,binary,result=frozen(tmp_path)
 monkeypatch.setattr(m.subprocess,'run',lambda *a,**k:pytest.fail('Frozen reference must not launch another build'))
 assert m.build({'benchmark':'example','image_id':'sha256:original'},tmp_path,'0-3',4)==result
 assert binary.read_bytes()==b'accepted-reference'

def test_refuses_changed_frozen_binary(tmp_path):
 out,binary,result=frozen(tmp_path);binary.write_bytes(b'changed')
 with pytest.raises(AssertionError):m.build({'benchmark':'example','image_id':'sha256:original'},tmp_path,'0-3',4)

def test_refuses_reuse_with_different_image(tmp_path):
 out,binary,result=frozen(tmp_path)
 with pytest.raises(AssertionError):m.build({'benchmark':'example','image_id':'sha256:different'},tmp_path,'0-3',4)

def test_failed_attempt_requires_isolated_retry(tmp_path):
 out,binary,result=frozen(tmp_path);result['status']='build_failed';(out/'build_result.json').write_text(json.dumps(result))
 with pytest.raises(RuntimeError,match='isolated retry'):m.build({'benchmark':'example','image_id':'sha256:original'},tmp_path,'0-3',4)
 assert binary.read_bytes()==b'accepted-reference'
