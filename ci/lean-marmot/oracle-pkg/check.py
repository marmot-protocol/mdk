"""Fail closed on changed Rust behavior, goldens, truncation or CLI errors."""
import json, os, struct, subprocess, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from differential import encode, decode, check, frames
base=Path(os.environ["WORK"])
exe=base/"bin/marmot-spec-oracle"
rust=base/"oracle/release/mdk-oracle"
def frame(b): return struct.pack("<I",len(b))+b
def run(args,data,code=0):
    p=subprocess.run([exe,*args],input=data,capture_output=True)
    check(p.returncode==code,args,p.returncode,code,p.stderr)
    return p.stdout
def stream(data,code=0): return run(['--wire-v1'],data,code)
check(run(['--version'],b'')==b'marmot-spec-oracle 1.0.0 wire-v1\n')
check(run(['--help'],b'').startswith(b'usage'))
run([],b'',64)
run(['--wire-v2'],b'',64)
check(stream(b'')==b'')
for bad in [b'\1',bytes(4),struct.pack('<I',65537),frame(b'junk'),frame(bytes(40)),frame(bytes(42)),frame(bytes(40)+b'\2')]:
    check(stream(bad,65)==b'')
valid=frame(bytes(41))
check(stream(valid+b'\1',65)==stream(valid))
rd,wr=os.pipe()
os.close(rd)
with os.fdopen(wr,'wb') as pipe:
    check(subprocess.run([exe,'--wire-v1'],input=valid,stdout=pipe).returncode==74)
invalid=frame(struct.pack('<5QB',0,0,1,1,1,0))
check(decode(stream(invalid)[4:])[0]==False)
print("PASS version, usage, empty stream, truncation, corrupt tags, oversized, bad suffix, EPIPE, invalid policy")
# Keep a single replayable frame even when the candidate disagrees early.
count = 0
for count, (request, expected, actual) in enumerate(zip(
    frames(base/"inputs.bin"), frames(base/"lean.bin"), frames(base/"rust.bin"), strict=True
), start=1):
    if expected != actual:
        replay = frame(request)
        (base/"case.bin").write_bytes(replay)
        raise ValueError(f"Mismatch at frame {count}, case.bin hex={replay.hex()}")
check(count == 200002, count)
print(count, "matching frames")
cases=json.loads((Path(os.environ['MDK'])/'formal/tamarin/policy_cases.json').read_text())
check(len(cases)>0)
data=b''.join(frame(encode(c,bs)) for c in cases for bs in [c['branches'],reversed(c['branches'])])
out=stream(data)
check(out==stream(data)==subprocess.run([rust],input=data,capture_output=True,check=True).stdout)
path=base/"cases.out"
path.write_bytes(out)
for (case,order),b in zip(((c,i) for c in cases for i in ['forward','reverse']),frames(path),strict=True):
    ok,winner,_,reason,_,_=decode(b)
    expected=case['expected']
    check(ok and (winner,reason)==(expected['branch'],expected['reason']),case['name'],order,winner,reason)
    print('PASS',case['name'],order,winner,reason)
print("policy cases",len(cases),"orders 2")
