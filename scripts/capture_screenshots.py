"""Capture real app screens using an isolated source copy and temporary SQLite DB."""
import argparse
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def capture(channel):
    output = ROOT / "docs" / "screenshots"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="medguard-demo-") as folder:
        source = Path(folder)
        for name in ("app.py", "medguard", "pages", "docs", ".streamlit"):
            origin = ROOT / name
            if origin.is_dir():
                shutil.copytree(origin, source / name,
                                ignore=shutil.ignore_patterns("__pycache__", "screenshots", ".DS_Store"))
            else:
                shutil.copy2(origin, source / name)
        (source / "data").mkdir()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        with (source / "server.log").open("w") as log:
            server = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "app.py",
                "--server.address=127.0.0.1", f"--server.port={port}",
                "--server.headless=true", "--browser.gatherUsageStats=false"], cwd=source, stdout=log, stderr=log)
            try:
                url = f"http://127.0.0.1:{port}"
                for _ in range(100):
                    try:
                        with urllib.request.urlopen(url + "/_stcore/health", timeout=1) as response:
                            if response.status == 200:
                                break
                    except OSError:
                        if server.poll() is not None:
                            raise RuntimeError((source / "server.log").read_text())
                        time.sleep(.2)
                else:
                    raise TimeoutError("Streamlit did not become ready")
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(channel=channel, headless=True)
                    try:
                        page = browser.new_page(viewport={"width": 1440, "height": 1080}, device_scale_factor=1)
                        def ready(title):
                            page.get_by_role("heading", name=title, exact=True).wait_for()
                            page.get_by_test_id("stDataFrame").first.wait_for()
                            page.locator('[data-testid="stStatusWidget"]:visible').wait_for(state="hidden")
                            page.evaluate("document.fonts.ready")
                            page.wait_for_timeout(800)
                            errors = page.get_by_test_id("stException")
                            if errors.count():
                                raise RuntimeError(errors.all_text_contents())
                        page.goto(url)
                        ready("Overview")
                        page.locator('.js-plotly-plot').first.wait_for()
                        page.screenshot(path=str(output / "overview.png"), full_page=True)
                        page.get_by_role("link", name="Open alert management →", exact=True).click()
                        ready("Alert Management")
                        page.screenshot(path=str(output / "investigation.png"), full_page=True)
                        # Separate context gives mobile its native collapsed sidebar state.
                        mobile = browser.new_page(viewport={"width": 390, "height": 844}, device_scale_factor=1, is_mobile=True, has_touch=True)
                        mobile.goto(url)
                        mobile.get_by_role("heading", name="Overview", exact=True).wait_for()
                        mobile.locator('.js-plotly-plot').first.wait_for()
                        mobile.locator('[data-testid="stStatusWidget"]:visible').wait_for(state="hidden")
                        mobile.evaluate("document.fonts.ready")
                        mobile.wait_for_timeout(800)
                        assert mobile.evaluate("document.documentElement.scrollWidth <= innerWidth"), "Page overflows mobile viewport"
                        mobile.screenshot(path=str(output / "overview-mobile.png"), full_page=True)
                    finally:
                        browser.close()
            finally:
                server.terminate()
                server.wait(timeout=15)
    print(f"Screenshots saved to {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--channel", default="chrome", help="Installed browser channel, e.g. chrome; use chromium after playwright install chromium")
    capture(parser.parse_args().channel)
