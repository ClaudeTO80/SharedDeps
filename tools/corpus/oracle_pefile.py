"""Independent oracle: prints imports/exports with pefile in the same
normalised format as tools/pedep_dump.cpp. Used only for diffing."""
import sys
import pefile

def lines_for(path):
    try:
        pe = pefile.PE(path, fast_load=False)
    except pefile.PEFormatError as e:
        return ["FILE " + path, "ERR " + str(e)]
    out = []
    for attr, delay in (("DIRECTORY_ENTRY_IMPORT", "0"), ("DIRECTORY_ENTRY_DELAY_IMPORT", "1")):
        for entry in getattr(pe, attr, []) or []:
            dll = entry.dll.decode("latin-1")
            for imp in entry.imports:
                # pefile fills imp.name from its ordinal tables (ordlookup) for
                # ordinal imports; use the raw flag so we compare the file's data.
                if getattr(imp, "import_by_ordinal", False) or not imp.name:
                    what = "ord:%d" % (imp.ordinal or 0)
                else:
                    what = imp.name.decode("latin-1")
                out.append("IMP %s %s %s" % (dll, delay, what))
    for sym in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or []:
        name = sym.name.decode("latin-1") if sym.name else "-"
        fwd = sym.forwarder.decode("latin-1") if sym.forwarder else "-"
        out.append("EXP %s %d %s" % (name, sym.ordinal, fwd))
    out.sort()
    return ["FILE " + path] + out

if __name__ == "__main__":
    for p in sys.argv[1:]:
        print("\n".join(lines_for(p)))
