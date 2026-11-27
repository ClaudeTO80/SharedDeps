# Parser comparison on real Windows binaries

This records what the PE parser was checked against, what matched, and what
did not. The numbers come from `tools/corpus/run_comparison.py` on a corpus
rebuilt by `tools/corpus/fetch_corpus.sh`.

## Corpus

| Set | Files | Source |
|---|---|---|
| x64 (PE32+) | 86 | PyPI wheels `win_amd64`: numpy 2.1.3, pillow 11.0.0, cryptography 43.0.3, pywin32 308 |
| x86 (PE32) | 26 | PyPI wheels `win32`: numpy 2.1.3, pillow 11.0.0 |
| **Total** | **112** | |

Binaries are not stored in this repository. The corpus is third-party code.

## Oracles

- **pefile** 2024.8.26: independent Python PE library. Compared on imports.
- **spec**: a short Python reader written from the PE/COFF specification. Compared on exports.

## Results

| Check | Result |
|---|---|
| Files parsed without error | 112 / 112 |
| Import facts compared against pefile | 17801, 0 mismatches |
| Export facts compared against spec | 27167, 0 mismatches |
| Runner detects a deliberate bug (export ordinal off by one) | yes, 110 files flagged |

Facts in the corpus, for coverage: 191 delay-load import facts,
1554 ordinal-only import facts, 14103 unnamed export facts.

## Disagreements that were resolved against pefile

Both were checked against the raw table bytes. In both, the parser follows
the specification and pefile does not.

1. **Ordinal imports named by pefile.** pefile fills in names for
   ordinal-only imports from its built-in tables (`ordlookup`). The parser
   reports the ordinal, as stored in the file. The oracle now uses pefile's
   `import_by_ordinal` flag to match.
2. **Export names and ordinals.** In `libscipy_openblas64_*.dll`, the raw
   name table maps `scipy_ssymm64_` to index 99, so its ordinal is 100.
   pefile reports that export as unnamed. The parser agrees with the raw
   data and with the spec oracle.
3. **Unnamed exports.** `mfc140u.dll` has `NumberOfNames = 0` and 14103
   non-zero function RVAs. The spec gives 14103 exports. pefile reports 9311.
   The parser agrees with the spec. `llvm-readobj` could not read this file
   (it reports a missing ordinal table), so it gives no verdict here.

## Known gaps

- **Forwarders are not verified on real binaries.** None of the 112 files
  contains a forwarder export, so this path is covered only by synthetic
  fixtures.
- **Delay-load descriptors with the legacy VA-based attribute** (bit 0 clear)
  are not in the corpus. The parser rejects them as `Malformed`.
- **The resolver is not compared with anything.** Checking it needs the
  reference tool (Dependencies) or Windows itself, and neither is available
  here. The graph is validated only by its synthetic test suite.
- **Only two oracles.** pefile and the spec reader can both be wrong.
  `llvm-readobj` was tried as a third but was unusable on this corpus.
- **Not run on Windows.** Every result here comes from Linux, reading the
  files as bytes. The parser has no OS calls, so this should not change the
  result, but it has not been observed.
