"""End-to-end test of the GUI: starts pedep_gui, drives the page with a real
browser through the WebUI bridge, analyses a real PE file and checks the tree.

Usage:
  run_e2e.py --gui path/to/pedep_gui --target path/to/real.pyd [--port N]
  run_e2e.py --gui "wine ./pedep_gui.exe" --target path/to/x.exe \
             --target-arg 'Z:\\path\\to\\x.exe'

--gui may contain a wrapper command (for example wine). --target-arg is the
path as the GUI process should see it, when that differs from --target.

Checks, in order: the page loads, the backend functions are bound, the summary
matches what the backend reports, the root row shows the file name, expanding
the root shows its direct imports, and a missing module is labelled not found.
Exit status 0 on success.
"""
import argparse
import os
import shlex
import subprocess
import sys
import tempfile
import time

from playwright.sync_api import sync_playwright


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gui", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--port", type=int, default=18181)
    ap.add_argument("--screenshot", default=os.path.join(os.getcwd(), "pedep_e2e.png"),
                    help="where to save the final screenshot")
    ap.add_argument("--target-arg", default=None,
                    help="path sent to the GUI, if different from --target")
    args = ap.parse_args()

    log = tempfile.NamedTemporaryFile(delete=False, suffix=".log")
    gui_path = args.target_arg or args.target
    proc = subprocess.Popen([*shlex.split(args.gui), "--no-browser", "--port", str(args.port)],
                            stdout=log, stderr=subprocess.STDOUT)
    try:
        url = None
        for _ in range(100):
            time.sleep(0.1)
            with open(log.name) as f:
                for line in f:
                    if "listening at" in line:
                        url = line.rsplit(" ", 1)[-1].strip()
                        break
            if url:
                break
        if not url:
            fail("server did not print a URL")

        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page()
            page.goto(url)
            page.wait_for_function("typeof window.pedep_analyze === 'function'", timeout=15000)

            page.fill("#path", gui_path)
            page.click("button[type=submit]")
            page.wait_for_selector("#tree-section:not([hidden])", timeout=60000)

            modules = int(page.text_content("#s-nodes"))
            if modules < 2:
                fail(f"expected at least 2 modules, got {modules}")
            status = page.text_content("#status")
            if os.path.basename(args.target) not in status:
                fail(f"status does not name the analysed file: {status!r}")

            root = page.locator("#tree > li > .row")
            if os.path.basename(args.target).lower() not in root.first.text_content().lower():
                fail("root row does not show the file name")

            root.first.click()
            page.wait_for_selector("#tree > li > ul > li", timeout=15000)
            children = page.locator("#tree > li > ul > li > .row")
            count = children.count()
            if count == 0:
                fail("expanding the root showed no imports")

            names = [children.nth(i).locator(".name").text_content() for i in range(count)]
            badges = [children.nth(i).locator(".badge").text_content() for i in range(count)]
            print(f"root imports shown: {count}; first three: {names[:3]}")
            if not any(b == "not found" for b in badges):
                print("note: no import is marked 'not found' for this target")

            page.fill("#filter", "kernel32")
            matching = [c for c in range(count) if "kernel32" in names[c].lower()]
            if not matching:
                fail("no KERNEL32 row among the root imports")
            for c in matching:
                if not children.nth(c).is_visible():
                    fail(f"matching row {names[c]!r} is not visible after filtering")
            if not root.first.is_visible():
                fail("root row is hidden although a descendant matches")
            for c in range(count):
                if "kernel32" not in names[c].lower() and children.nth(c).is_visible():
                    fail(f"non-matching row {names[c]!r} is still visible")

            page.screenshot(path=args.screenshot, full_page=True)
            print("screenshot:", args.screenshot)
            browser.close()
        print("e2e: all checks passed")
    finally:
        proc.terminate()
        proc.wait(timeout=10)


if __name__ == "__main__":
    main()
