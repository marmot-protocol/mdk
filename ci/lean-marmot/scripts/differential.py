"""Wire codec from the Lean selector handoff."""
import struct

reasons = ["none","effective_depth","quorum_tie","witness_score_tie","priority_tie",
           "committer_tie","digest_tie","exact_tie"]
def check(ok, *info):
    if not ok:
        raise ValueError(info)

def frames(path):
    with open(path,"rb") as f:
        while prefix := f.read(4):
            n, = struct.unpack('<I',prefix)
            check(0<n<=131072,n)
            b = f.read(n)
            check(len(b)==n,"truncated")
            yield b

def many(xs):
    return b''.join(b'\1'+x for x in xs)+b'\0'
def blob(b):
    return many(bytes([x]) for x in b.encode())
def encode(c,branches):
    p = c["policy"]
    def branch(b):
        rank = b["tip_digest"].removeprefix('g')
        check(rank in ("ff","00"),rank)
        pr = {"privileged":0,"admin":0,"ordinary":1,"member":1}[b.get("tip_priority","ordinary")]
        return (blob(b["id"])+struct.pack("<QQB",b["fork_epoch"],b["tip_epoch"],pr)
                +blob(b.get("tip_committer",b["id"]))+bytes.fromhex(rank)*32
                +many(struct.pack("<Q",w["epoch"])+blob(w["sender"]) for w in b["app_witnesses"]))
    return struct.pack("<5Q",c["current_tip_epoch"],p["max_rewind_commits"],
                       p["witness_quorum_senders_per_epoch"],p["witness_quorum_epochs"],
                       p["max_witness_override_depth"])+many(branch(b) for b in branches)

class Reader:
    def __init__(self,src):
        self.b,self.i=src,0
    def byte(self):
        self.i+=1
        return self.b[self.i-1]
    def flag(self):
        v=self.byte()
        check(v in (0,1),v)
        return bool(v)
    def blob(self):
        v=bytearray()
        while self.flag():
            v.append(self.byte())
        return bytes(v)
    def unpack(self,fmt):
        x=struct.unpack_from(fmt,self.b,self.i)
        self.i+=struct.calcsize(fmt)
        return x
    def finish(self):
        check(self.i==len(self.b),"trailing")
def decode(b):
    r=Reader(b)
    valid=r.flag()
    winner,runner=[r.blob().decode() if r.flag() else None for _ in range(2)]
    reason=reasons[r.byte()]
    rows=[]
    while r.flag():
        rows.append((r.blob().decode(),*r.unpack("<BQQBQ")))
    effects=r.byte()
    check(effects==(3 if valid and winner is not None else 0))
    r.finish()
    return valid,winner,runner,reason,rows,effects
