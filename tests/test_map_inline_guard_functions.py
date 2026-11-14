import importlib.util
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'analysis'))
from map_inline_guard_functions import map_function

def sample(extra=()):
 return [(10,'movslq 0x1(%rip),%rax # 200000 <guard>'),(10,'mov $0x100000,%rbp'),*extra,(11,'mov 0x0(%rbp),%rcx'),(12,'mov (%rcx,%rax,1),%dl'),(13,'add $0x1,%dl'),(14,'adc $0x0,%dl'),(15,'mov %dl,(%rcx,%rax,1)')]

def test_verified_direct_guard_index():
 r=map_function(sample(),{0x200000:66},0x100000);assert r[0][0]==66 and r[0][2]
def test_rejects_index_hashing():
 s=sample();s.insert(3,(11,'xor $0x1234,%eax'));assert not map_function(s,{0x200000:66},0x100000)[0][2]
def test_rejects_unrelated_bitmap_base():
 assert not map_function(sample(),{0x200000:66},0x100004)[0][2]
def test_rejects_branch_before_write():
 s=sample();s.insert(-1,(14,'jne 0x9999'));assert not map_function(s,{0x200000:66},0x100000)[0][2]
def test_rejects_clobbered_hoisted_pointer():
 assert not map_function(sample([(5,'xor %ebp,%ebp')]),{0x200000:66},0x100000)[0][2]
def test_rejects_nondominating_pointer_definition():
 s=sample();s[1]=(9,'nop');s.insert(0,(0,'mov $0x100000,%rbp'));s.insert(1,(0,'jne 0x1234'));assert not map_function(s,{0x200000:66},0x100000)[0][2]

def test_rejects_pointer_clobber_after_guard_with_loop_backedge():
 s=sample();s[1]=(9,'nop');s.insert(0,(0,'mov $0x100000,%rbp'));s += [(16,'xor %ebp,%ebp'),(17,'jmp 0xa')]
 assert not map_function(s,{0x200000:66},0x100000)[0][2]

def test_rejects_arbitrary_byte_store_without_counter_update():
 s=sample();s[3]=(12,'mov $0x1,%dl')
 assert not map_function(s,{0x200000:66},0x100000)[0][2]

def test_rejects_low_high_byte_counter_alias():
 s=sample();s[3]=(12,'mov (%rcx,%rax,1),%dl');s[4]=(13,'add $0x1,%dh')
 assert not map_function(s,{0x200000:66},0x100000)[0][2]
