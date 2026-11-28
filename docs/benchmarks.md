# Resolver benchmark

This document reports the measured cost of parsing and resolving the dependency
graph of real Windows binaries. It is a measurement, not a comparison: the
figures below say how fast and how large this implementation is on one host.
They do not show that it is faster than lucasg Dependencies, which has not been
measured (see "Not measured").

## Method

- Tool: `tools/bench/bench_resolver.cpp`, target `pedep_bench` (Release build).
- Driver: `tools/bench/run_bench.py`. One process per root, so each peak RSS
  belongs to one root.
- Input: the 112-file corpus described in `docs/comparison.md`, listed in
  `corpus_abs.txt` (absolute paths). Files are PE32 and PE32+ images from PyPI
  Windows wheels.
- Repetitions: 7 per root and mode. Reported times are the median of the 7
  runs; `resolve_us_min` is also stored in the CSV.
- Two search configurations:
  - `isolated`: the search order contains only the root's own directory.
  - `corpus`: every directory of the corpus is also on the search path. This
    simulates a populated PATH and makes the graph reach real modules.
- Both configurations set the system and Windows directories to paths that do
  not exist, so `KERNEL32.dll` and other system modules are reported as
  `notfound`. The graphs are therefore smaller than the same binaries would
  produce on Windows.
- Peak RSS is read by the benchmark from `VmHWM` in `/proc/self/status`. An
  earlier version read `ru_maxrss` from a forked child, which can inherit the
  peak of the forking parent; that version was discarded.

Reproduce:

```sh
cmake -S . -B build-bench -DCMAKE_BUILD_TYPE=Release -DPEDEP_BUILD_TESTS=OFF
cmake --build build-bench --target pedep_bench
python3 tools/bench/run_bench.py --bench build-bench/pedep_bench \
    --list /path/to/corpus_abs.txt --reps 7 --out bench.csv
```

## Environment

- CPU: Intel Xeon @ 2.10 GHz, virtual machine with 2 vCPUs.
- Memory: 8 GiB.
- Compiler: GCC 13.3.0, Release, `-Wall -Wextra -Wpedantic -Wshadow -Werror`.
- OS: Linux. Page cache warm: the corpus was read earlier in the session. Cold
  disk reads were not measured.
- Noise: a shared VM with two vCPUs. Absolute times vary between runs; the
  orders of magnitude are what this data supports.

## Results

Times are per root, median of 7 runs.

| Metric | isolated | corpus |
|---|---|---|
| Roots measured | 112 (112 ok, 0 failed) | 112 (112 ok, 0 failed) |
| Resolve time, median | 23.4 µs | 332.2 µs |
| Resolve time, p90 | 46.3 µs | 650.1 µs |
| Resolve time, max | 1917 µs | 4403 µs |
| Sum over all roots | 10.1 ms | 52.8 ms |
| Parse of the root only, median | 23.6 µs | 21.7 µs |
| Nodes per graph, median / max | 9 / 40 | 16 / 40 |
| Edges per graph, median / max | 8 / 63 | 19 / 90 |
| Found / not found / API Set (median) | 1 / 5 / 3 | 1 / 5 / 6 |
| Roots that load at least one dependency | 5 of 112 | 55 of 112 |
| Largest total bytes read per graph | 6.4 MiB | 19.9 MiB |
| `exists` probes per graph, median / max (corpus) | — | 155 / 803 |
| Peak RSS per process, median | 3.8 MiB | 4.0 MiB |
| Peak RSS per process, max | 27.5 MiB | 27.6 MiB |

Baseline: a process that only starts and reports an error (non-PE input) has a
peak RSS of 3.6 MiB. The median run therefore adds about 0.2 MiB over the
process baseline.

## Findings

1. **Resolution is fast in absolute terms.** Median cost is 23 µs in the
   isolated configuration and 332 µs in the corpus configuration, which reads
   more files and probes more directories.
2. **In the corpus configuration, the cost is dominated by reading and parsing
   dependencies, not by file probes.** A least-squares fit of resolve time
   against probes and bytes read, over the 112 roots, gives:
   - about 1.9 µs per `exists` probe (median 155 probes per root, max 803);
   - about 254 µs per MiB of dependency bytes read and parsed;
   - R² = 0.965.

   Roots that load no dependency resolve in a median 151 µs; roots that load at
   least one resolve in a median 638 µs. An earlier hypothesis, that probes were
   the main cost, was checked and rejected. The fit is over 112 points on one host,
   so the coefficients are indicative, not general.
3. **Peak memory is set by the largest image read, not by the graph.** The
   parser reads each whole file into a `std::vector` (`parse_pe_file` in
   `src/pe_image.cpp`). The largest corpus file is 19.8 MiB (`libscipy_openblas`
   DLL), and the process that reads it peaks at 27.5 MiB. `_umath_linalg.pyd`
   is 108 KiB, but its graph loads that same 19.8 MiB DLL, so its peak is 26 MiB.
   The same whole-file read is also the main time cost (finding 2), so it is the
   clearest efficiency item the measurements expose. Reading only the
   headers, the section table and the import/export directories would bound the
   memory by the size of those tables rather than by the file size. Not
   implemented yet; to be measured after the change.

## Not measured

- **lucasg Dependencies.** The benchmark has no counterpart for it. Its
  release binary is a Windows x64 executable, the SourceForge mirror is not
  reachable from the build environment, and building its sources needs MSVC and
  the Windows SDK. The source repository was cloned read-only for inspection.
  A fair comparison needs both tools on the same Windows host, with the same
  root list, the same search path, and the same measurement (wall time and peak
  working set for a complete graph).
- **Windows.** The benchmark runs on Linux. On Windows the search order is real
  (KnownDLLs, System32, PATH), graphs are larger, and the memory figure must come
  from `GetProcessMemoryInfo`, not from `/proc`.
- **Cold cache and disk I/O.** All runs use a warm page cache.
- **Forwarders and VA-based delay-load tables** are not exercised by the corpus;
  see the gaps listed in `docs/comparison.md`.

## Consequence for claims

The project can state that resolution of a typical image takes tens of
microseconds on this host and that peak memory is dominated by the largest image
read. It cannot yet state that it is more efficient than lucasg Dependencies.
