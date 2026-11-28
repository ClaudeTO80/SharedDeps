#!/usr/bin/env python3
"""@file run_bench.py
@brief Runs pedep_bench over a list of root images and writes a CSV summary.

Each root runs in its own process, so the peak RSS reported by the kernel
(wait4 ru_maxrss) belongs to that root alone. Two search configurations are
measured: "isolated" (root directory only) and "corpus" (every corpus
directory is on the search path).

Usage:
    run_bench.py --bench build-bench/pedep_bench --list corpus_abs.txt \
                 --reps 7 --out results.csv
"""

import argparse
import csv
import os
import statistics
import subprocess
import sys

FIELDS = [
    "file", "mode", "nodes", "edges", "found", "notfound", "apiset",
    "loads", "probes", "bytes", "parse_us_med", "resolve_us_min", "resolve_us_med",
    "maxrss_kb", "reps", "error",
]


def parse_result_line(text):
    """@return dict of key=value pairs from the RESULT line, or None."""
    for line in text.splitlines():
        if line.startswith("RESULT "):
            return dict(pair.split("=", 1) for pair in line[7:].split() if "=" in pair)
    return None


def run_measured(bench, root, mode, reps, path_dirs_file):
    """@return (result dict or None, peak RSS in KiB, error text).

    The peak RSS is reported by the benchmark itself (VmHWM), so the figure
    does not include the memory of this driver process.
    """
    cmd = [bench, root, mode, str(reps)]
    if mode == "corpus":
        cmd.append(path_dirs_file)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    result = parse_result_line(proc.stdout)
    if proc.returncode != 0 or result is None:
        return None, 0, proc.stderr.strip() or f"exit status {proc.returncode}"
    return result, int(result.get("rss_kib", 0)), ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bench", required=True)
    ap.add_argument("--list", required=True, help="file with one absolute root path per line")
    ap.add_argument("--reps", type=int, default=7)
    ap.add_argument("--modes", default="isolated,corpus")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    with open(args.list, encoding="utf-8") as f:
        roots = [line.strip() for line in f if line.strip()]
    modes = [m for m in args.modes.split(",") if m]

    rows = []
    for mode in modes:
        for root in roots:
            result, rss_kb, error = run_measured(args.bench, root, mode, args.reps, args.list)
            row = {k: "" for k in FIELDS}
            row.update({"file": os.path.basename(root), "mode": mode, "maxrss_kb": rss_kb,
                        "reps": args.reps})
            if result is None:
                row["error"] = error or "no RESULT line"
            elif "error" in result:
                row["error"] = result["error"]
            else:
                row.update({k: result[k] for k in result if k in FIELDS and k not in ("file", "mode")})
            rows.append(row)
            print(f"{mode:9s} {row['file'][:50]:50s} nodes={row['nodes']:>5s} "
                  f"rss={rss_kb:>7d}KiB resolve_med_us={row['resolve_us_med'] or '-'} "
                  f"{row['error']}", file=sys.stderr)

    with open(args.out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    for mode in modes:
        ok = [r for r in rows if r["mode"] == mode and not r["error"]]
        if not ok:
            continue
        times = [float(r["resolve_us_med"]) for r in ok]
        nodes = [int(r["nodes"]) for r in ok]
        rss = [int(r["maxrss_kb"]) for r in ok]
        total = sum(1 for r in rows if r["mode"] == mode)
        print(f"[{mode}] roots={total} ok={len(ok)} failed={total - len(ok)}")
        print(f"  resolve median per root: {statistics.median(times):.1f} us, "
              f"max {max(times):.1f} us, total {sum(times) / 1000:.1f} ms")
        print(f"  nodes per graph: median {statistics.median(nodes):.0f}, max {max(nodes)}")
        print(f"  peak RSS per process: median {statistics.median(rss) / 1024:.1f} MiB, "
              f"max {max(rss) / 1024:.1f} MiB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
