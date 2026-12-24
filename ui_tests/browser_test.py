"""End-to-end browser checks and verified synthetic dashboard screenshots."""
from datetime import datetime, timedelta, timezone
import json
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
        hold_resume, resume_started, release_resume = threading.Event(), threading.Event(), threading.Event()
        def browser_probe(host, port, warn_days):
            if host == "portal.example.test" and hold_resume.is_set():
                resume_started.set()
                release_resume.wait(15)
            return demo_probe(host, port, warn_days)
        monitor = Monitor(store, 900, browser_probe)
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
                # History filters operate on retained events and do not alter them.
                all_events=page.locator("#eventRows article").count()
                portal_id=page.locator("#eventTarget option").filter(has_text="portal.example.test").get_attribute("value")
                page.locator("#eventTarget").select_option(portal_id)
                assert page.locator("#eventRows article").count()>0
                assert all("portal.example.test" in row.inner_text() for row in page.locator("#eventRows article").all())
                page.locator("#eventTarget").select_option("all")
                page.locator("#eventWindow").select_option("day")
                assert 0<page.locator("#eventRows article").count()<all_events
                page.locator("#eventWindow").select_option("all")

                portal=page.locator("#rows tr").filter(has_text="portal.example.test")
                portal.get_by_role("button",name="Pause",exact=True).click()
                expect(portal.locator(".badge")).to_contain_text("Paused")
                expect(portal.get_by_role("button",name="Check",exact=True)).to_be_disabled()
                expect(page.locator("#pausedCount")).to_have_text("Paused: 1")
                expect(page.locator("#warning")).to_have_text("0")
                page.locator("#filter").select_option("paused")
                expect(page.locator("#rows tr")).to_have_count(1)
                hold_resume.set()
                portal.get_by_role("button",name="Resume",exact=True).click()
                expect(page.locator("#rows tr")).to_have_count(0)
                assert resume_started.wait(2)
                page.locator("#filter").select_option("pending")
                expect(portal.locator(".badge")).to_contain_text("Pending")
                expect(portal).to_contain_text("Last observed: Expiring soon")
                expect(page.locator("#warning")).to_have_text("0")
                expect(page.locator("#pausedCount")).to_have_text("Paused: 0")
                release_resume.set();hold_resume.clear()
                page.locator("#filter").select_option("all")
                expect(portal.locator(".badge")).to_contain_text("Expiring soon")
                expect(page.locator("#warning")).to_have_text("1")

                # A demo backup may include only fictional targets. Existing
                # duplicates are kept intact; paused additions are not checked.
                page.on("dialog",lambda dialog:dialog.accept())
                sample={"format":"cybwatch-targets","schema_version":1,"demo":True,"targets":[
                    {"host":"portal.example.test","port":443,"label":"Do not overwrite","warn_days":30,"paused":True},
                    {"host":"imported.example.test","port":8443,"label":"Imported","warn_days":14,"paused":True}]}
                page.locator("#importFile").set_input_files({"name":"config.json","mimeType":"application/json","buffer":json.dumps(sample).encode()})
                expect(page.locator("#total")).to_have_text("5")
                expect(page.locator("#message")).to_contain_text("Added: 1")
                expect(page.locator("#message")).to_contain_text("1 existing duplicates skipped")
                imported=page.locator("#rows tr").filter(has_text="imported.example.test")
                expect(imported.locator(".badge")).to_contain_text("Paused")
                expect(imported.get_by_role("button",name="Check",exact=True)).to_be_disabled()
                expect(portal).to_contain_text("Example portal")
                with page.expect_download() as downloaded:
                    page.locator('[data-i="configExport"]').click()
                assert downloaded.value.suggested_filename=="cybwatch-targets-DEMO.json"
                backup=json.loads(Path(downloaded.value.path()).read_text(encoding="utf-8"))
                assert set(backup)=={"format","schema_version","demo","targets"} and backup["demo"] is True
                assert all(set(t)=={"host","port","label","warn_days","paused"} for t in backup["targets"])
                assert any(t["host"]=="imported.example.test" and t["paused"] for t in backup["targets"])
                invalid={**sample,"targets":[{**sample["targets"][1],"host":"invalid.example.test","unexpected":"forbidden"}]}
                page.locator("#importFile").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(invalid).encode()})
                expect(page.locator("#message")).to_have_class("error")
                expect(page.locator("#total")).to_have_text("5")
                imported.get_by_role("button",name="Remove",exact=True).click()
                expect(page.locator("#total")).to_have_text("4")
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
                expect(offline.locator("#importTargets")).to_be_disabled()
                expect(offline.locator("#offlineImportNote")).to_be_visible()
                offline_portal=offline.locator("#rows tr").filter(has_text="portal.example.test")
                offline_portal.get_by_role("button",name="Pause",exact=True).click()
                expect(offline_portal.locator(".badge")).to_contain_text("Paused")
                with offline.expect_download() as downloaded:
                    offline.locator('[data-i="configExport"]').click()
                assert downloaded.value.suggested_filename=="cybwatch-targets-DEMO.json"
                document=json.loads(Path(downloaded.value.path()).read_text(encoding="utf-8"))
                assert document["demo"] is True and any(t["host"]=="portal.example.test" and t["paused"] for t in document["targets"])
                offline_portal.get_by_role("button",name="Resume",exact=True).click()
                expect(offline.locator("#pausedCount")).to_have_text("Paused: 0")
                assert not remote_requests,remote_requests
                browser.close()
            print("CybWatch: browser interactions and screenshots passed.")
        finally:
            release_resume.set()
            server.shutdown(); thread.join(); server.server_close(); monitor.close()


if __name__ == "__main__":
    main()
