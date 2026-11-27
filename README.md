# pedep

Static dependency analysis for Windows PE images (PE32 and PE32+).
A C++23 library, with a self-contained test suite.

**Status: early.** The PE parser handles imports, delay-load imports and
exports, including forwarders. The resolver builds the dependency graph
with the safe DLL search order, KnownDLLs, forwarders, API Set
classification and architecture checks. Not yet written: SxS manifests,
API Set schema redirection, and the WebUI frontend.

## Design goals

- **No external inputs.** Test fixtures are generated in memory by
  `tests/support/pe_builder.cpp`. The suite needs no Windows binaries, no
  third-party test framework and no network.
- **Portable core.** The parser works on a byte span. It has no OS calls
  and does not depend on host endianness, struct layout or alignment.
- **Bounds-checked reads only.** Malformed input returns a `ParseError`.
  Undefined behaviour is not an acceptable outcome.

## Build and test

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DPEDEP_SANITIZE=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

Options:

| Option | Default | Meaning |
|---|---|---|
| `PEDEP_BUILD_TESTS` | ON | Build the test executable |
| `PEDEP_WARNINGS_AS_ERRORS` | ON | `-Werror` / `/WX` |
| `PEDEP_SANITIZE` | OFF | ASan and UBSan (GCC and Clang only) |

Consumers use `find_package`:

```cmake
find_package(pedep 0.1 REQUIRED)
target_link_libraries(app PRIVATE pedep::pedep)
```

## Verified

| Toolchain | Host | Config | Result |
|---|---|---|---|
| GCC 13.3 | Linux x86_64 | Debug, ASan + UBSan, `-Werror` | pass |
| Clang 18.1 | Linux x86_64 | Debug, `-Werror` (no sanitizers) | pass |
| GCC 13.3 | Linux x86_64 | Release, installed, external consumer via `find_package` | pass |

Mutation checks, run in scratch copies: a wrong ordinal flag in the parser,
and a swapped application/System32 search order in the resolver. Both make
the suite fail. The second check found a missing test case (same DLL in two
directories), which has now been added.

## Known gaps

- **Clang 18 with libstdc++ 13.** Clang 18 defines `__cpp_concepts` as
  201907, which libstdc++ 13 rejects for `<expected>`. The Clang leg above
  was built with `-D__cpp_concepts=202002L -Wno-builtin-macro-redefined`.
  This is a workaround for the test host, not a project setting. A newer
  Clang or libc++ removes the need for it.
- **Clang sanitizers** were not run: the ASan runtime for Clang 18 is not
  installed on the test host. Sanitizer coverage currently comes from GCC.
- **Windows and MSVC** are not tested yet. The code avoids POSIX APIs and
  is written to compile with MSVC, but that has not been checked.
  The first MSVC run is still open.
- **Delay-load descriptors** with the legacy VA-based attribute (bit 0 clear)
  are reported as `Malformed`, not converted using the image base.
- **Resolver simplifications.** KnownDLLs are accepted only if the file
  exists in the system directory. The loader maps them from the KnownDLLs
  object directory, which is not modelled. The current directory is never
  searched (SafeDLLSearchMode). API Set names are classified, not resolved.
- **Section raw data** that is shorter than the virtual size is treated as
  truncation, not zero-filled as the loader would do.
