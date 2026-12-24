"""Defensive regressions using only isolated synthetic fixtures."""
from email.message import Message
import json
import os
import ssl
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
from http.client import HTTPConnection

import cybwatch as w


class InputAndStorageTests(unittest.TestCase):
    def test_ambiguous_unicode_requires_explicit_punycode(self):
        with self.assertRaises(ValueError):
            w.normalize("faß.example.test")
        self.assertEqual(w.normalize("xn--fa-hia.example.test")[0],"xn--fa-hia.example.test")
        self.assertEqual(w.normalize("пример.рф")[0],"xn--e1afmkfd.xn--p1ai")
        for host in ("127.1", "0177.0.0.1", "fe80::1%fixture\nline", "fe80::1%fixture\x1b[0m"):
            with self.subTest(host=host),self.assertRaises(ValueError):w.normalize(host)
        self.assertEqual(w.normalize("fe80::1%3")[0],"fe80::1%3")

    def test_csv_prefix_controls(self):
        for value in ("\tplain","\rplain","\nplain"," \t=1+1","＝1+1"):
            with self.subTest(value=value):self.assertTrue(w.csv_safe(value).startswith("'"))

    @unittest.skipIf(os.name!="posix","POSIX symlink and mode test")
    def test_safe_atomic_save(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)/"private"; folder.mkdir(mode=0o700)
            target=folder/"targets.json"; sentinel=folder/"fixture.txt";sentinel.write_text("unchanged")
            (folder/"targets.tmp").symlink_to(sentinel)
            store=w.Store(target);store.save()
            self.assertEqual(sentinel.read_text(),"unchanged")
            self.assertFalse(target.is_symlink())
            self.assertEqual(target.stat().st_mode & 0o777,0o600)

    def test_invalid_store_does_not_reset_or_load(self):
        with tempfile.TemporaryDirectory() as d:
            file=Path(d)/"targets.json"; bad={"targets":[{"id":"invalid","host":"https://bad.example.test"}]}
            text=json.dumps(bad);file.write_text(text)
            with self.assertRaises(ValueError):w.Store(file)
            self.assertEqual(file.read_text(),text)


class MonitorTests(unittest.TestCase):
    def test_deleted_waiting_job_not_probed(self):
        # Five workers occupied by synthetic blocking checks, never real TLS.
        with tempfile.TemporaryDirectory() as d:
            store=w.Store(Path(d)/"targets.json")
            started=threading.Event(); release=threading.Event();done=threading.Event(); calls=[]
            def fake(host,port,days):
                calls.append(host)
                if len(calls)>=5:started.set()
                if host.startswith("first"):release.wait(3)
                else:done.set()
                return {"status":"healthy"}
            monitor=w.Monitor(store,60,fake)
            try:
                for i in range(5):store.add({"host":f"first{i}.example.test"})
                monitor.queue();self.assertTrue(started.wait(2))
                t=store.add({"host":"deleted.example.test"});monitor.queue(t["id"])
                self.assertTrue(store.remove(t["id"]))
                kept=store.add({"host":"kept.example.test"});monitor.queue(kept["id"])
                release.set();self.assertTrue(done.wait(2));monitor.close()
                self.assertIn("kept.example.test",calls)
                self.assertNotIn("deleted.example.test",calls)
            finally:release.set();monitor.close()


    def test_churn_never_retains_deleted_waiting_jobs(self):
        with tempfile.TemporaryDirectory() as d:
            store=w.Store(Path(d)/"targets.json")
            entered=threading.Event(); release=threading.Event();calls=[]
            def fake(host,port,days):
                calls.append(host)
                if len(calls)>=w.PROBE_WORKERS:entered.set()
                release.wait(3)
                return {"status":"healthy"}
            monitor=w.Monitor(store,60,fake)
            try:
                for i in range(w.PROBE_WORKERS):store.add({"host":f"worker{i}.example.test"})
                monitor.queue();self.assertTrue(entered.wait(2))
                for i in range(w.MAX_TARGETS+2):
                    target=store.add({"host":f"pending{i}.example.test"})
                    monitor.queue(target["id"]);store.remove(target["id"]);monitor.cancel(target["id"])
                with monitor.condition:
                    self.assertEqual(len(monitor.jobs),0)
                    self.assertLessEqual(len(monitor.pending),w.PROBE_WORKERS)
            finally:release.set();monitor.close()
            self.assertTrue(all(host.startswith("worker") for host in calls))

class LocalApiTests(unittest.TestCase):
    def test_unauthenticated_get_and_secret_not_in_html(self):
        with tempfile.TemporaryDirectory() as d:
            store=w.Store(Path(d)/"targets.json")
            monitor=w.Monitor(store,60,lambda *a:{"status":"healthy"})
            server=w.ThreadingHTTPServer(("127.0.0.1",0),w.App)
            server.store,server.monitor=store,monitor
            th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
            def request(path,headers=None):
                c=HTTPConnection("127.0.0.1",server.server_port,timeout=3)
                c.request("GET",path,headers=headers or {})
                r=c.getresponse();body=r.read();status=r.status;c.close();return status,body
            try:
                status,body=request("/");self.assertEqual(status,200)
                self.assertNotIn(w.TOKEN.encode(),body)
                for path in ("/api/targets","/api/export","/api/history/export"):
                    self.assertEqual(request(path)[0],403)
                self.assertEqual(request("/api/targets",{"X-CybWatch-Token":w.TOKEN})[0],200)
                self.assertEqual(request("/api/targets",{"X-CybWatch-Token":w.TOKEN,"Origin":"http://evil.example.test"})[0],403)
            finally:
                server.shutdown();th.join();server.server_close();monitor.close()

    def test_transport_boundary_and_invalid_token(self):
        handler=w.App.__new__(w.App)
        handler.server=Mock(container_mode=False)
        handler.client_address=("192.0.2.1",1)
        handler.headers=Message()
        handler.headers["Host"]="127.0.0.1:8787"
        handler.headers["X-CybWatch-Token"]=w.TOKEN
        self.assertFalse(handler.authorized())
        handler.client_address=("127.0.0.1",1)
        self.assertTrue(handler.authorized())
        handler.headers.replace_header("X-CybWatch-Token","é")
        self.assertFalse(handler.authorized())
        handler.headers.replace_header("X-CybWatch-Token",w.TOKEN)
        handler.headers["Host"]="127.0.0.1:8787"
        self.assertFalse(handler.authorized())

class DeadlineTests(unittest.TestCase):
    def test_dns_deadline_and_bounded_workers(self):
        resolver=w.BoundedResolver()
        release=threading.Event()
        entered=threading.Event()
        def fake_resolver(*a,**kw):
            entered.set();release.wait(2)
            return []
        start=time.monotonic()
        try:
            with patch("cybwatch.socket.getaddrinfo",side_effect=fake_resolver):
                with self.assertRaises(TimeoutError):resolver.resolve("synthetic.example.test",443,time.monotonic()+0.1)
                self.assertLess(time.monotonic()-start,1)
                self.assertTrue(entered.is_set())
        finally:release.set()

    def test_probe_uses_shared_deadline(self):
        error=ssl.SSLCertVerificationError(1,"synthetic verification failure")
        error.verify_message="synthetic mismatch"
        captured=[]
        def fake_handshake(host,port,ctx,timeout):
            captured.append(timeout)
            if len(captured)==1:
                time.sleep(0.03)
                raise error
            raise TimeoutError("synthetic deadline")
        with patch("cybwatch.handshake",side_effect=fake_handshake):
            r=w.probe("synthetic.example.test",443,30,timeout=1)
        self.assertEqual(r["status"],"unreachable")
        self.assertFalse(r["trusted"])
        self.assertIn("Separate metadata check failed",r["error"])
        self.assertEqual(len(captured),2)
        self.assertLess(captured[1],captured[0])

    def test_cancelled_check_never_connects(self):
        with patch("cybwatch.handshake") as connect:
            result=w.probe("synthetic.example.test",443,30,cancelled=lambda:True)
        connect.assert_not_called()
        self.assertEqual(result["status"],"unreachable")

    def test_http_absolute_connection_lifetime(self):
        # One synthetic local partial request, never a flood.
        with patch("cybwatch.HTTP_DEADLINE",0.15):
            server=w.ThreadingHTTPServer(("127.0.0.1",0),w.App)
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                with socket.create_connection(server.server_address,timeout=1) as client:
                    client.sendall(b"GET / HTTP/1.1\r\n")
                    started=time.monotonic()
                    self.assertEqual(client.recv(1),b"")
                    self.assertLess(time.monotonic()-started,1)
            finally:server.shutdown();thread.join();server.server_close()

    def test_http_slot_cap(self):
        server=w.ThreadingHTTPServer(("127.0.0.1",0),w.App)
        try:
            for _ in range(w.MAX_HTTP_WORKERS):self.assertTrue(server.slots.acquire(False))
            self.assertFalse(server.slots.acquire(False))
            fake=Mock()
            with patch.object(server,"shutdown_request") as shutdown:
                server.process_request(fake,("127.0.0.1",1))
                shutdown.assert_called_once_with(fake)
        finally:
            for _ in range(w.MAX_HTTP_WORKERS):server.slots.release()
            server.server_close()
