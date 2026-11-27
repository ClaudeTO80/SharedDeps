"""Third oracle: exports read straight from the PE/COFF specification, no
pefile. Prints the same EXP lines as tools/pedep_dump.cpp.
Spec rules used:
  ordinal of function index i = Base + i
  name j maps to function index AddressOfNameOrdinals[j]
  an export with function RVA 0 is unused and skipped
  name tables are only read when NumberOfNames > 0"""
import struct, sys

def rva_to_off(secs, rva):
    for va, vs, rawp, rawsz in secs:
        span = vs if vs else rawsz
        if va <= rva < va + span:
            return rawp + (rva - va)
    raise ValueError("rva %x" % rva)

def exports(path):
    d = open(path, "rb").read()
    lfanew = struct.unpack_from("<I", d, 0x3C)[0]
    nsec = struct.unpack_from("<H", d, lfanew + 6)[0]
    optsz = struct.unpack_from("<H", d, lfanew + 20)[0]
    opt = lfanew + 24
    magic = struct.unpack_from("<H", d, opt)[0]
    ndir_off = opt + (108 if magic == 0x20B else 92)
    ndir = struct.unpack_from("<I", d, ndir_off)[0]
    dirs_off = opt + (112 if magic == 0x20B else 96)
    secs = []
    sec_off = opt + optsz
    for i in range(nsec):
        s = sec_off + 40 * i
        vs, va, rs, rp = struct.unpack_from("<IIII", d, s + 8)
        secs.append((va, vs, rp, rs))
    if ndir < 1:
        return []
    erva, esz = struct.unpack_from("<II", d, dirs_off)
    if erva == 0:
        return []
    e = rva_to_off(secs, erva)
    # IMAGE_EXPORT_DIRECTORY: Characteristics, TimeDateStamp, Major, Minor,
    # Name, Base, NumberOfFunctions, NumberOfNames, AddressOfFunctions,
    # AddressOfNames, AddressOfNameOrdinals (11 fields, 40 bytes).
    _, _, _, _, _, base, nfun, nnam, faddr, naddr, oaddr = struct.unpack_from("<IIHHIIIIIII", d, e)
    out = []
    names_by_index = {}
    if nnam > 0:
        no, oo = rva_to_off(secs, naddr), rva_to_off(secs, oaddr)
        for j in range(nnam):
            nrva = struct.unpack_from("<I", d, no + 4 * j)[0]
            nm = d[rva_to_off(secs, nrva):].split(b"\0", 1)[0].decode("latin-1")
            names_by_index[struct.unpack_from("<H", d, oo + 2 * j)[0]] = nm
    fo = rva_to_off(secs, faddr)
    for i in range(nfun):
        frva = struct.unpack_from("<I", d, fo + 4 * i)[0]
        if frva == 0:
            continue
        out.append("EXP %s %d %s" % (names_by_index.get(i, "-") or "-", base + i, "-"))
    return out

if __name__ == "__main__":
    for p in sys.argv[1:]:
        print("FILE " + p)
        for l in sorted(exports(p)):
            print(l)
