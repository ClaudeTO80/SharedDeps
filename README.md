# pedep

Static dependency analysis for Windows PE images (PE32 and PE32+).
A C++23 library, with a self-contained test suite.

**Status: early.** The PE parser handles imports, delay-load imports and
exports, including forwarders. The dependency resolver (search order, API
Sets, SxS) and the WebUI frontend are not written yet.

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

Mutation check: a deliberately wrong ordinal flag in a scratch copy of the
parser makes the suite fail, so the tests do detect parser errors.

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
- **Section raw data** that is shorter than the virtual size is treated as
  truncation, not zero-filled as the loader would do.
