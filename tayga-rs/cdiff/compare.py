
import struct, sys

def parse_grouped(path):
    d = open(path,'rb').read()
    groups = {}
    o = 0; cur = None
    while o < len(d):
        (n,) = struct.unpack_from('<I', d, o)
        if n == 0xffffffff:
            cur = struct.unpack_from('<I', d, o+4)[0]
            o += 8
        else:
            groups.setdefault(cur, []).append(d[o+4:o+4+n])
            o += 4 + n
    return groups

def parse_corpus(path):
    d = open(path,'rb').read()
    recs = []
    o = 0
    while o + 16 <= len(d):
        ver, fail = d[o], d[o+1]
        scen = struct.unpack_from('<H', d, o+2)[0]
        now = struct.unpack_from('<q', d, o+4)[0]
        (n,) = struct.unpack_from('<I', d, o+12)
        recs.append((ver, fail, scen, now, d[o+16:o+16+n]))
        o += 16 + n
    return recs

c = parse_grouped(sys.argv[1])
r = parse_grouped(sys.argv[2])
corpus = parse_corpus(sys.argv[3]) if len(sys.argv) > 3 else None

first = None
for i in sorted(set(c) | set(r)):
    if c.get(i, []) != r.get(i, []):
        first = i
        break
if first is None and set(c) == set(r):
    print(f"ALL {sum(len(v) for v in c.values())} OUTPUTS IDENTICAL across {len(c)} inputs")
    sys.exit(0)
print(f"first diverging input #{first}")
if corpus:
    ver, fail, scen, now, pkt = corpus[first]
    print(f"ver={ver} fail={fail} scen={scen} now={now} len={len(pkt)}")
    print("input:", pkt.hex())
print(f"C  outputs ({len(c.get(first,[]))}):")
for x in c.get(first, []): print("  ", x.hex())
print(f"RS outputs ({len(r.get(first,[]))}):")
for x in r.get(first, []): print("  ", x.hex())
