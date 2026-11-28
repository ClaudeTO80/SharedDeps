# pedep GUI (WebUI prototype)

A browser front end for the analysis library. The C++ side uses
[webui](https://github.com/webui-dev/webui) for the window and the bridge; the
page itself has no external resources.

## Layout

| Path | Purpose |
|---|---|
| `src/analysis.*` | Analysis session. No webui dependency; unit-tested. |
| `src/json.hpp` | JSON string escaping. The backend only writes JSON. |
| `src/main.cpp` | webui glue: binds `pedep_analyze` and `pedep_node`, serves `web/`. |
| `web/` | Static page: `index.html`, `app.js`, `style.css`. |
| `tests/test_analysis.cpp` | Unit tests of the session on synthetic fixtures. |
| `tests/e2e/run_e2e.py` | Browser test: starts the server, drives the page with Playwright. |

## Build

The GUI is off by default, so the core library keeps no external dependency.

```sh
cmake -S . -B build -G Ninja -DPEDEP_BUILD_GUI=ON -Dwebui_DIR=/path/to/webui/share/webui
cmake --build build
```

webui must be built and installed first (`cmake --install`). Upstream installs
no version file, so the package is checked for presence only.

## Run

```sh
build/app/pedep_gui              # opens the default browser
build/app/pedep_gui --no-browser --port 18080   # prints the URL; for tests
```

Enter the path of an executable or DLL and press Analyse. The summary lists
module counts; the tree expands one module at a time and fetches its imports on
demand. The filter applies to the rows that are already loaded.

## Known limits

- **System DLLs resolve only on Windows.** On other hosts the system directory
  is empty unless `PEDEP_SYSTEM_DIR` is set, so `KERNEL32.dll` and similar show
  as "not found". This is expected there, not an analysis error.
- **The whole graph is resolved at once.** Only the presentation is lazy. For
  very large applications, lazy resolution is the next step, and it needs a
  measurement before it is built.
- **KnownDLLs are read from the registry on Windows.** This path is compiled
  for Windows and run under Wine, but has not been checked on Windows itself.
- **The frontend is a plain tree.** No graph view yet.
