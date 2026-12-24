"""Target-only configuration backup, merge and pause regressions."""
import json
import csv
import io
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from http.client import HTTPConnection

import cybwatch as w


def item(host, *, port=443, label="", paused=False, warn_days=30):
    return {"host":host,"port":port,"label":label,"warn_days":warn_days,"paused":paused}


def config(*targets, demo=False):
    return {"format":"cybwatch-targets","schema_version":1,"demo":demo,"targets":list(targets)}


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file=Path(self.tmp.name)/"targets.json"
        self.store=w.Store(self.file)

    def test_roundtrip_target_fields_and_merge(self):
        old=self.store.add({"host":"fixture.example.test","label":"Original"})
        self.store.update_result(old["id"],{"status":"healthy","days":30})
        self.store.set_paused(old["id"],True)
        exported=self.store.export_config()
        self.assertEqual(exported,config(item("fixture.example.test",label="Original",paused=True)))
        self.assertNotIn(old["id"],json.dumps(exported))
        result=self.store.import_config(config(item("FIXTURE.example.test",label="Do not overwrite"),
                                               item("new.example.test",port=8443,paused=True)))
        self.assertEqual((len(result["ids"]),result["skipped"]),(1,1))
        loaded=w.Store(self.file).list()
        self.assertEqual(loaded[0]["label"],"Original")
        self.assertTrue(loaded[0]["paused"])
        self.assertEqual(loaded[0]["result"]["status"],"healthy")
        self.assertEqual(loaded[1]["port"],8443)
        self.assertTrue(loaded[1]["paused"])
        self.assertIsNone(loaded[1]["result"])

    def test_paused_csv_is_not_reported_healthy_and_backup_is_bounded(self):
        target=self.store.add({"host":"fixture.example.test","label":"=SUM(1,2)"})
        self.store.update_result(target["id"],{"status":"healthy","days":30})
        self.store.set_paused(target["id"],True)
        row=next(csv.DictReader(io.StringIO(w.report_csv(self.store.list()))))
        self.assertEqual(row["status"],"paused")
        self.assertEqual(row["last_status"],"healthy")
        self.assertTrue(row["label"].startswith("'="))
        entries=[item("a"*60+"."+"b"*60+"."+"c"*60+f".{i}.example.test",
                      label="Ж"*80,paused=True) for i in range(w.MAX_TARGETS-1)]
        self.store.import_config(config(*entries))
        backup=json.dumps(self.store.export_config(),ensure_ascii=False,indent=2).encode("utf-8")
        self.assertLessEqual(len(backup),w.MAX_IMPORT_BYTES)
        self.assertEqual(len(json.loads(backup)["targets"]),w.MAX_TARGETS)

    def test_invalid_or_duplicate_import_atomic(self):
        self.store.add({"host":"existing.example.test"})
        before=self.file.read_bytes()
        valid=item("valid.example.test")
        invalid=[config(valid,item("https://invalid.example.test")),
                 config(valid,item("VALID.example.test")),
                 config(valid,{**item("bad.example.test"),"id":"not allowed"}),
                 {**config(valid),"session":"not allowed"},
                 config(valid,item("bad.example.test",paused=1)),
                 config(valid,item("bad.example.test",warn_days=0)),
                 config(valid,demo=True)]
        for document in invalid:
            with self.subTest(document=document),self.assertRaises(ValueError):
                self.store.import_config(document)
            self.assertEqual(self.file.read_bytes(),before)
            self.assertEqual(len(self.store.list()),1)

    def test_capacity_and_failed_save_atomic(self):
        self.store.add({"host":"existing.example.test"})
        before=self.file.read_bytes()
        with patch("cybwatch.MAX_TARGETS",2):
            with self.assertRaises(ValueError):
                self.store.import_config(config(item("new1.example.test"),item("new2.example.test")))
        self.assertEqual(self.file.read_bytes(),before)
        with patch.object(self.store,"save",side_effect=OSError("synthetic disk failure")):
            with self.assertRaises(OSError):
                self.store.import_config(config(item("new.example.test")))
        self.assertEqual(self.file.read_bytes(),before)
        self.assertEqual(len(self.store.list()),1)

    def test_paused_revision_and_migration(self):
        t=self.store.add({"host":"pause.example.test"})
        original=self.store.probe_targets()[0]["revision"]
        self.assertTrue(self.store.set_paused(t["id"],True))
        self.assertFalse(self.store.probe_current(t["id"],original))
        self.assertTrue(w.Store(self.file).list()[0]["paused"])
        self.assertTrue(self.store.set_paused(t["id"],False))
        self.store.update_result(t["id"],{"status":"healthy"},revision=original)
        self.assertIsNone(self.store.list()[0]["result"])
        current=self.store.probe_targets()[0]["revision"]
        self.assertNotEqual(original,current)
        self.store.update_result(t["id"],{"status":"warning"},revision=current)
        self.assertEqual(self.store.list()[0]["result"]["status"],"warning")

    def test_resumed_stale_result_stays_pending_until_fresh_commit(self):
        target=self.store.add({"host":"stale.example.test"})
        key=target["id"]
        stale={"status":"healthy","days":90,"trusted":True,
               "checked_at":"2020-01-01T12:00:00+00:00","expires_at":"2020-04-01T12:00:00+00:00",
               "fingerprint":"a"*64}
        self.store.update_result(key,stale)
        first_events=self.store.snapshot()["events"]
        original=self.store.probe_targets()[0]["revision"]
        self.store.set_paused(key,True)
        self.store.set_paused(key,False)
        resumed=self.store.list()[0]
        self.assertTrue(resumed["awaiting_refresh"])
        self.assertEqual(resumed["result"],stale)
        self.assertEqual(self.store.snapshot()["events"],first_events)
        row=next(csv.DictReader(io.StringIO(w.report_csv(self.store.list()))))
        self.assertEqual((row["status"],row["last_status"]),("pending","healthy"))
        self.store.update_result(key,{"status":"healthy"},revision=original)
        self.store.update_result(key,{"status":"healthy"})
        self.assertTrue(self.store.list()[0]["awaiting_refresh"])
        # A restart must not promote the old observation to current healthy.
        reopened=w.Store(self.file)
        self.assertTrue(reopened.list()[0]["awaiting_refresh"])
        self.assertEqual(reopened.list()[0]["result"],stale)
        self.assertEqual(reopened.snapshot()["events"],first_events)
        revision=reopened.probe_targets()[0]["revision"]
        with patch.object(reopened,"save",side_effect=OSError("synthetic commit failure")):
            with self.assertRaises(OSError):
                reopened.update_result(key,{"status":"warning"},revision=revision)
        self.assertTrue(reopened.list()[0]["awaiting_refresh"])
        self.assertEqual(reopened.snapshot()["events"],first_events)
        # A completed failed check is a new observation, not a stale healthy
        # result. Last certificate remains available for a future change.
        reopened.update_result(key,{"status":"unreachable","error":"synthetic timeout"},revision=revision)
        fresh=w.Store(self.file)
        self.assertFalse(fresh.list()[0]["awaiting_refresh"])
        self.assertEqual(fresh.list()[0]["result"]["status"],"unreachable")
        self.assertEqual(fresh.list()[0]["last_certificate"]["fingerprint"],"a"*64)
        self.assertEqual(len(fresh.snapshot()["events"]),len(first_events)+1)
        self.assertEqual(fresh.snapshot()["events"][-1]["previous_status"],"healthy")
        row=next(csv.DictReader(io.StringIO(w.report_csv(fresh.list()))))
        self.assertEqual(row["status"],"unreachable")

    def test_legacy_defaults_and_pause_failure_rollback(self):
        # Previous release files omit the pause field. Loading does not rewrite
        # the file; the next successful save migrates it.
        old={"targets":[{"id":"a"*16,"host":"legacy.example.test","port":443,"label":"",
                         "warn_days":30,"result":None,"last_certificate":None}],"events":[]}
        self.file.write_text(json.dumps(old))
        before=self.file.read_bytes()
        store=w.Store(self.file)
        self.assertFalse(store.list()[0]["paused"])
        revision=store.probe_targets()[0]["revision"]
        with patch.object(store,"save",side_effect=OSError("synthetic disk failure")):
            with self.assertRaises(OSError):store.set_paused("a"*16,True)
        self.assertTrue(store.probe_current("a"*16,revision))
        self.assertEqual(self.file.read_bytes(),before)
        self.assertTrue(store.set_paused("a"*16,True))
        self.assertTrue(w.Store(self.file).list()[0]["paused"])

    def test_demo_config_never_accepted_as_real(self):
        sample=config(item("demo.example.test",paused=True),demo=True)
        with self.assertRaises(ValueError):self.store.import_config(sample)
        with self.assertRaises(ValueError):
            self.store.import_config(config(item("real.example.com"),demo=True),demo=True)
        self.assertEqual(len(self.store.import_config(sample,demo=True)["ids"]),1)


class MonitorPauseTests(unittest.TestCase):
    def test_pause_resume_cancels_waiting_and_stale_result(self):
        with tempfile.TemporaryDirectory() as d:
            store=w.Store(Path(d)/"targets.json")
            entered=threading.Event();release=threading.Event();new_done=threading.Event()
            call_count=[]
            t=store.add({"host":"pause.example.test"})
            def fake(host,port,days):
                call_count.append(host)
                if len(call_count)==1:
                    entered.set();release.wait(3)
                    return {"status":"healthy"}
                new_done.set()
                return {"status":"warning"}
            monitor=w.Monitor(store,60,fake)
            try:
                monitor.queue(t["id"]);self.assertTrue(entered.wait(2))
                self.assertTrue(store.set_paused(t["id"],True))
                monitor.cancel(t["id"])
                monitor.queue();self.assertEqual(len(call_count),1)
                self.assertTrue(store.set_paused(t["id"],False))
                monitor.queue(t["id"]);self.assertTrue(new_done.wait(2))
                for _ in range(50):
                    if (store.list()[0].get("result") or {}).get("status")=="warning":break
                    time.sleep(.01)
                release.set();monitor.close()
                self.assertEqual(store.list()[0]["result"]["status"],"warning")
                self.assertEqual(call_count,["pause.example.test"]*2)
            finally:release.set();monitor.close()


    def test_waiting_paused_target_never_probed(self):
        with tempfile.TemporaryDirectory() as d:
            store=w.Store(Path(d)/"targets.json")
            entered=threading.Event();release=threading.Event();kept=threading.Event();calls=[]
            def fake(host,*a):
                calls.append(host)
                if len(calls)>=w.PROBE_WORKERS:entered.set()
                if host.startswith("worker"):release.wait(3)
                else:kept.set()
                return {"status":"healthy"}
            monitor=w.Monitor(store,60,fake)
            try:
                for i in range(w.PROBE_WORKERS):store.add({"host":f"worker{i}.example.test"})
                monitor.queue();self.assertTrue(entered.wait(2))
                target=store.add({"host":"paused.example.test"})
                monitor.queue(target["id"]);store.set_paused(target["id"],True);monitor.cancel(target["id"])
                active=store.add({"host":"kept.example.test"});monitor.queue(active["id"])
                release.set();self.assertTrue(kept.wait(2))
                monitor.close()
                self.assertNotIn("paused.example.test",calls)
                self.assertTrue(store.list()[w.PROBE_WORKERS]["paused"])
            finally:release.set();monitor.close()


class ConfigApiTests(unittest.TestCase):
    def test_auth_import_export_pause_and_bounded_parse(self):
        with tempfile.TemporaryDirectory() as d:
            store=w.Store(Path(d)/"targets.json");calls=[]
            def fake(host,*a):
                calls.append(host);return {"status":"healthy"}
            monitor=w.Monitor(store,60,fake)
            server=w.ThreadingHTTPServer(("127.0.0.1",0),w.App)
            server.store,server.monitor,server.demo=store,monitor,False
            th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
            def req(method,path,body=None,token=w.TOKEN):
                c=HTTPConnection("127.0.0.1",server.server_port,timeout=3)
                headers={"Content-Type":"application/json"}
                if token:headers["X-CybWatch-Token"]=token
                c.request(method,path,body,headers=headers)
                r=c.getresponse();data=r.read();status=r.status;c.close();return status,data
            try:
                payload=json.dumps(config(item("paused.example.test",paused=True)))
                self.assertEqual(req("POST","/api/targets/import",payload,token="")[0],403)
                self.assertEqual(req("GET","/api/targets/export",token="")[0],403)
                status,body=req("POST","/api/targets/import",payload)
                self.assertEqual(status,201)
                self.assertEqual(json.loads(body),{"added":1,"skipped":0})
                t=store.list()[0];self.assertTrue(t["paused"])
                self.assertEqual(req("POST","/api/check/"+t["id"])[0],409)
                self.assertEqual(req("GET","/api/targets/export")[0],200)
                self.assertEqual(json.loads(req("GET","/api/targets/export")[1]),config(item("paused.example.test",paused=True)))
                self.assertEqual(req("POST","/api/targets/"+t["id"]+"/resume")[0],200)
                self.assertFalse(store.list()[0]["paused"])
                self.assertEqual(req("POST","/api/targets/"+t["id"]+"/pause")[0],200)
                self.assertTrue(store.list()[0]["paused"])
                duplicate='{"format":"cybwatch-targets","schema_version":1,"demo":false,"targets":[],"targets":[]}'
                self.assertEqual(req("POST","/api/targets/import",duplicate)[0],400)
                with patch("cybwatch.MAX_IMPORT_BYTES",32):
                    self.assertEqual(req("POST","/api/targets/import",payload)[0],400)
                self.assertEqual(len(store.list()),1)
            finally:
                server.shutdown();th.join();server.server_close();monitor.close()
