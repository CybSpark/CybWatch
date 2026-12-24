"""End-to-end browser checks and verified synthetic dashboard screenshots."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import threading
import sys
import os

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cybwatch import App, Store, Monitor, ThreadingHTTPServer, demo_data, demo_probe, TOKEN
from playwright.sync_api import sync_playwright, expect


def main():
    screenshots = Path("screenshots")
    screenshots.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        store = Store(Path(tmp) / "targets.json")
        demo_data(store)
        monitor = Monitor(store, 900, demo_probe)
        server = ThreadingHTTPServer(("127.0.0.1", 0), App)
        server.store, server.monitor, server.demo = store, monitor, True
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1440, "height": 940}, device_scale_factor=1)
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(f"http://127.0.0.1:{server.server_port}")
                expect(page.locator("#sessionGate")).to_be_visible()
                expect(page.locator("#workspace")).to_be_hidden()
                assert page.request.get(f"http://127.0.0.1:{server.server_port}/api/targets").status == 403
                assert TOKEN not in page.content()
                # Private session link unlocks the same tab, even after a bare URL.
                page.goto(f"http://127.0.0.1:{server.server_port}/#session={TOKEN}")
                page.locator("#rows tr").nth(3).wait_for()
                assert "#session=" not in page.url
                page.reload()
                page.locator("#rows tr").nth(3).wait_for()
                expect(page.locator("#sessionGate")).to_be_hidden()
                assert page.locator("#demoBanner").is_visible()
                assert page.locator("#total").inner_text() == "4"
                assert page.locator("#healthy").inner_text() == "1"
                assert page.locator("#warning").inner_text() == "1"
                assert page.locator("#issues").inner_text() == "2"
                assert int(page.locator("#eventTotal").inner_text()) > 4
                assert int(page.locator("#alertTotal").inner_text()) > 0
                page.locator("#eventFilter").select_option("certificate_changed")
                assert page.locator("#eventRows article").count() == 1
                assert "Certificate changed" in page.locator("#eventRows").inner_text()
                page.locator("#eventFilter").select_option("alerts")
                assert page.locator("#eventRows article").count() > 0
                assert page.locator("#eventRows .badge.healthy").count() == 0
                page.locator("#eventFilter").select_option("all")
                page.screenshot(path=str(screenshots / "cybwatch-desktop.png"), full_page=True)
                page.locator("#filter").select_option("issues")
                assert page.locator("#rows tr").count() == 2
                page.locator("#filter").select_option("all")
                page.locator("#search").fill("portal")
                assert page.locator("#rows tr").count() == 1
                page.locator("#search").fill("")
                page.locator("#lang").click()
                assert "Всего адресов" in page.locator("body").inner_text()
                assert "История сертификатов и оповещения" in page.locator("body").inner_text()
                with page.expect_download() as downloaded:
                    page.get_by_role("link",name="↓ История CSV",exact=True).click()
                assert downloaded.value.suggested_filename=="cybwatch-history-DEMO.csv"
                assert b"certificate_changed" in Path(downloaded.value.path()).read_bytes()
                page.locator("#host").fill("new.example.test")
                page.locator("#addForm button").click()
                expect(page.locator("#total")).to_have_text("5")
                page.on("dialog", lambda d: d.accept())
                page.locator("#rows tr").filter(has_text="new.example.test").get_by_role("button", name="Удалить").click()
                expect(page.locator("#total")).to_have_text("4")
                with page.expect_download() as downloaded:
                    page.get_by_role("link", name="↓ Скачать CSV").click()
                assert "DEMO" in downloaded.value.suggested_filename
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                page.screenshot(path=str(screenshots / "cybwatch-mobile.png"), full_page=True)
                assert not errors, errors
                offline = browser.new_page(viewport={"width":1440,"height":940})
                remote_requests=[]
                offline.on("request", lambda r: remote_requests.append(r.url) if r.url.startswith(("http:","https:")) else None)
                offline.goto((Path(__file__).resolve().parents[1]/"demo.html").as_uri())
                expect(offline.locator("#total")).to_have_text("4")
                assert offline.locator("#demoBanner").is_visible()
                assert int(offline.locator("#eventTotal").inner_text())>4
                offline.locator("#eventFilter").select_option("certificate_changed")
                assert offline.locator("#eventRows article").count()==1
                with offline.expect_download() as downloaded:
                    offline.locator('[data-i="historyExport"]').click()
                assert downloaded.value.suggested_filename=="cybwatch-history-DEMO.csv"
                assert b"certificate_changed" in Path(downloaded.value.path()).read_bytes()
                assert not remote_requests,remote_requests
                browser.close()
            print("CybWatch: browser interactions and screenshots passed.")
        finally:
            server.shutdown(); thread.join(); server.server_close(); monitor.close()


if __name__ == "__main__":
    main()
