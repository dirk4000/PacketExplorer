"""Verify the static Pages demo fetches and loads its bundled synthetic PCAP."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 0), partial(QuietHandler, directory=str(ROOT)))
Thread(target=server.serve_forever, daemon=True).start()
with sync_playwright() as pw:
    browser = pw.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
    page = browser.new_page(viewport={"width": 1360, "height": 900})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    response = page.goto(f"http://127.0.0.1:{server.server_port}/index.html?demo=topology")
    assert response and response.status == 200
    page.wait_for_function(
        "document.querySelector('#message')?.textContent==='Loaded the synthetic topology demo.'",
        timeout=60000,
    )
    assert "topology-demo.pcap" in page.locator("#files").inner_text()
    assert not errors, errors
    browser.close()
server.shutdown()
print("PASS Pages demo loads the bundled synthetic topology capture")
