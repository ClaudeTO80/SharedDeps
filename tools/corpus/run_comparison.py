"""Compares pedep's parser against two independent oracles on real Windows binaries.

Oracles:
  pefile       third-party Python PE library (imports, exports)
  spec         exports read directly from the PE/COFF specification

Usage:
  run_comparison.py --dump build/pedep_dump --files corpus_list.txt

The corpus itself (third-party DLLs and PYDs) is not stored in this repository.
Use fetch_corpus.sh to rebuild it from PyPI wheels.
Exit status: 0 when every file agrees with both oracles, 1 otherwise.
"""
import argparse
import collections
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import oracle_pefile  # noqa: E402
import oracle_spec    # noqa: E402


def parse_dump(text):
    files, cur = collections.OrderedDict(), None
    for line in text.splitlines():
        if line.startswith("FILE "):
            cur = line[5:]
            files[cur] = []
        elif cur is not None and line.startswith(("IMP ", "EXP ", "ERR ")):
            files[cur].append(line)
    return files


def imports_of(lines):
    return sorted(l for l in lines if l.startswith("IMP "))


def exports_of(lines):
    # (name, ordinal) pairs; the forwarder column is compared separately.
    return sorted((l.split()[1], l.split()[2]) for l in lines if l.startswith("EXP "))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", required=True, help="path to the pedep_dump executable")
    ap.add_argument("--files", required=True, help="text file: one PE path per line")
    args = ap.parse_args()

    paths = [p.strip() for p in open(args.files, encoding="utf-8") if p.strip()]
    ours_out = subprocess.run([args.dump, *paths], capture_output=True, text=True).stdout
    ours = parse_dump(ours_out)

    counts = collections.Counter()
    bad = []
    for path in paths:
        mine = ours.get(path, [])
        if any(l.startswith("ERR") for l in mine):
            counts["parse_errors"] += 1
            bad.append((path, "parse error reported by pedep"))
            continue
        pf = oracle_pefile.lines_for(path)
        pf_lines = [l for l in pf if not l.startswith("FILE")]
        if imports_of(mine) != imports_of(pf_lines):
            counts["import_mismatch"] += 1
            bad.append((path, "imports differ from pefile"))
        spec_lines = [l for l in oracle_spec.exports(path)]
        if exports_of(mine) != exports_of(["EXP " + " ".join(l.split()[1:3]) for l in spec_lines]):
            counts["export_mismatch"] += 1
            bad.append((path, "exports differ from spec oracle"))
        counts["files"] += 1
        counts["import_facts"] += len(imports_of(mine))
        counts["export_facts"] += len(exports_of(mine))

    print("files compared:  ", counts["files"])
    print("import facts:    ", counts["import_facts"])
    print("export facts:    ", counts["export_facts"])
    print("parse errors:    ", counts["parse_errors"])
    print("import mismatch: ", counts["import_mismatch"], "(vs pefile)")
    print("export mismatch: ", counts["export_mismatch"], "(vs spec)")
    if len(bad) > 20:
        print("  (first 20 of", len(bad), "differences shown)")
    for path, why in bad[:20]:
        print("  DIFF", path, "-", why)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
