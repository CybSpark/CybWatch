import csv
import io
import ipaddress
import json
import ssl
import socket
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from cybwatch import App, Monitor, Store, ThreadingHTTPServer, TOKEN, MAX_EVENTS, classify, normalize, probe, report_csv, events_csv


def make_cert(now, start=-1, end=45):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now + timedelta(days=start))
            .not_valid_after(now + timedelta(days=end))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    return cert, key


class CoreTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 24, 12, tzinfo=timezone.utc)

    def test_normalize(self):
        self.assertEqual(normalize("Example.COM."), ("example.com", 443))
        self.assertEqual(normalize("::1", 8443), ("::1", 8443))
        self.assertEqual(normalize("пример.рф")[0], "xn--e1afmkfd.xn--p1ai")
        for host in ["https://example.com", "example.com/path", "example.com@127.0.0.1", "x y", "-x", ""]:
            with self.subTest(host=host), self.assertRaises(ValueError):
                normalize(host)
        for port in [0, 65536, True, 443.2, "abc"]:
            with self.subTest(port=port), self.assertRaises(ValueError):
                normalize("example.com", port)

    def test_statuses(self):
        start = self.now - timedelta(days=1)
        for delta, trusted, expected in [(40, True, "healthy"), (30, True, "warning"), (0, True, "expired"),
                                         (-1, False, "expired"), (40, False, "untrusted")]:
            self.assertEqual(classify(start, self.now+timedelta(days=delta), self.now, trusted, 30)[0], expected)
        self.assertEqual(classify(self.now+timedelta(days=1), self.now+timedelta(days=50), self.now, True, 30)[0], "not_yet_valid")

    def test_probe_verification(self):
        cert, _ = make_cert(self.now)
        der = cert.public_bytes(serialization.Encoding.DER)
        with patch("cybwatch.handshake", return_value=(der, "TLSv1.3")):
            r = probe("localhost", 443, 30, now=self.now)
        self.assertTrue(r["trusted"])
        self.assertEqual(r["status"], "healthy")
        self.assertEqual(r["days"], 45)
        self.assertEqual(len(r["fingerprint"]), 64)

    def test_probe_untrusted_and_connection_error(self):
        cert, _ = make_cert(self.now)
        der = cert.public_bytes(serialization.Encoding.DER)
        err = ssl.SSLCertVerificationError(1, "self-signed certificate")
        err.verify_message = "self-signed certificate"
        with patch("cybwatch.handshake", side_effect=[err, (der, "TLSv1.3")]):
            r = probe("localhost", 443, 30, now=self.now)
        self.assertFalse(r["trusted"])
        self.assertEqual(r["status"], "untrusted")
        with patch("cybwatch.handshake", side_effect=TimeoutError("timeout")):
            self.assertEqual(probe("localhost", 443, 30)["status"], "unreachable")

    def test_store_and_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"targets.json"
            s=Store(path)
            target=s.add({"host":"example.com","label":"=SUM(1,2)","warn_days":7})
            with self.assertRaises(ValueError):
                s.add({"host":"example.com"})
            s.update_result(target["id"], {"status":"healthy","days":40})
            self.assertEqual(Store(path).list()[0]["result"]["days"],40)
            lines=list(csv.reader(io.StringIO(report_csv(s.list()))))
            self.assertEqual(lines[1][0],"'=SUM(1,2)")
            self.assertTrue(s.remove(target["id"]))
            self.assertEqual(Store(path).list(),[])


class HistoryTest(unittest.TestCase):
    def result(self,status="healthy",fingerprint="a"*64,days=40,trusted=True):
        return dict(status=status,fingerprint=fingerprint,days=days,trusted=trusted,
                    checked_at="2026-12-24T12:00:00+00:00",expires_at="2027-02-02T12:00:00+00:00")

    def test_persistent_transitions_and_change_after_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"targets.json"
            store=Store(path)
            target=store.add({"host":"example.test","label":"=example"})
            ident=target["id"]
            store.update_result(ident,self.result())
            store.update_result(ident,self.result(days=39))
            store.update_result(ident,self.result("warning",days=30))
            store.update_result(ident,{"status":"unreachable","error":"timeout"})
            store.update_result(ident,{"status":"unreachable","error":"timeout"})
            # Restart, then recover with same fingerprint: no false renewal.
            store=Store(path)
            store.update_result(ident,self.result("warning",days=29))
            store.update_result(ident,{"status":"unreachable"})
            # Different fingerprint observed after outage; unverified is not healthy.
            store.update_result(ident,self.result("untrusted",fingerprint="b"*64,trusted=False))
            events=Store(path).snapshot()["events"]
            self.assertEqual([e["kind"] for e in events],[
                "first_check","status_changed","status_changed","status_changed",
                "status_changed","status_changed","certificate_changed"])
            self.assertEqual(events[-1]["previous_fingerprint"],"a"*64)
            self.assertEqual(events[-1]["fingerprint"],"b"*64)
            self.assertFalse(events[-1]["trusted"])
            self.assertTrue(events[-2]["alert"])
            self.assertFalse(events[0]["alert"])
            self.assertTrue(events[1]["alert"])
            self.assertIn("'=example",events_csv(events))
            self.assertTrue(store.remove(ident))
            self.assertEqual(Store(path).snapshot()["events"],[])
            store.update_result(ident,self.result())
            self.assertEqual(Store(path).snapshot()["events"],[])

    def test_migration_and_bounded_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"targets.json"
            path.write_text(json.dumps({"targets":[dict(id="a"*16,host="example.test",port=443,label="",
                warn_days=30,result=self.result())]}))
            s=Store(path)
            self.assertEqual(s.snapshot()["events"],[])
            s.update_result("a"*16,self.result(fingerprint="b"*64))
            self.assertEqual([e["kind"] for e in s.snapshot()["events"]],["certificate_changed"])
            with patch("cybwatch.MAX_EVENTS",3):
                for i in range(6):
                    s.update_result("a"*16,self.result(status="warning" if i%2==0 else "healthy",fingerprint="b"*64))
                self.assertEqual(len(s.snapshot()["events"]),3)
                self.assertEqual(len(Store(path).snapshot()["events"]),3)
            self.assertEqual(MAX_EVENTS,500)


class HTTPTest(unittest.TestCase):
    def test_api_security_and_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            store=Store(Path(tmp)/"targets.json")
            monitor=Monitor(store, 60, lambda *args: {"status":"warning","days":7})
            server=ThreadingHTTPServer(("127.0.0.1",0),App)
            server.store,server.monitor=store,monitor
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            port=server.server_port
            def req(method,path,body=None,token=TOKEN,host="localhost"):
                c=HTTPConnection("127.0.0.1",port,timeout=5)
                headers={"Host":f"{host}:{port}","X-CybWatch-Token":token}
                c.request(method,path,body=json.dumps(body) if body is not None else None,headers=headers)
                r=c.getresponse();data=r.read();status=r.status;c.close();return status,data
            try:
                self.assertEqual(req("GET","/",host="evil.example")[0],403)
                self.assertIn(b"CybWatch",req("GET","/")[1])
                # Source pages are public, but session keys and all data are not.
                self.assertNotIn(TOKEN.encode(),req("GET","/")[1])
                self.assertEqual(req("GET","/api/targets",token="wrong")[0],403)
                self.assertEqual(req("POST","/api/targets",{"host":"localhost"},token="wrong")[0],403)
                self.assertEqual(req("POST","/api/targets",{"host":"https://bad.example"})[0],400)
                status,body=req("POST","/api/targets",{"host":"localhost","port":443})
                self.assertEqual(status,201)
                ident=json.loads(body)["id"]
                self.assertEqual(req("POST","/api/targets",{"host":"localhost"})[0],400)
                self.assertEqual(req("POST","/api/check")[0],202)
                self.assertIn(b"localhost",req("GET","/api/export")[1])
                for _ in range(50):
                    if json.loads(req("GET","/api/targets")[1])["events"]:
                        break
                    threading.Event().wait(0.02)
                self.assertIn(b"first_check",req("GET","/api/history/export")[1])
                self.assertEqual(req("GET","/api/history/export",host="evil.example")[0],403)
                self.assertEqual(req("DELETE","/api/targets/"+ident)[0],200)
                self.assertEqual(json.loads(req("GET","/api/targets")[1])["targets"],[])
            finally:
                server.shutdown();thread.join();server.server_close();monitor.close()



class LiveTLSTest(unittest.TestCase):
    def test_self_signed_tls_real_handshake(self):
        now=datetime.now(timezone.utc)
        cert,key=make_cert(now)
        with tempfile.TemporaryDirectory() as tmp:
            cert_path=Path(tmp)/"cert.pem"; key_path=Path(tmp)/"key.pem"
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert_path,key_path)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1",0));listener.listen(2);listener.settimeout(10)
                accepted=[]
                def serve():
                    for _ in range(2):
                        try:
                            raw,_=listener.accept()
                            accepted.append(True)
                            with raw:
                                raw.settimeout(8)
                                try:
                                    with ctx.wrap_socket(raw,server_side=True):
                                        pass
                                except ssl.SSLError:
                                    pass
                        except TimeoutError:
                            break
                thread=threading.Thread(target=serve,daemon=True);thread.start()
                # Literal address matches the bound listener and SAN. Use the
                # normal total timeout, including system trust initialization.
                result=probe("127.0.0.1",listener.getsockname()[1],30)
                thread.join(11)
                self.assertEqual(result["status"],"untrusted", result.get("error"))
                self.assertEqual(len(accepted),2,"Expected verification and separate metadata handshake")
                self.assertIn("Verification failed on the first connection",result["error"])
                self.assertFalse(result["trusted"])
                self.assertGreaterEqual(result["days"],44)
                self.assertIn("CN=localhost",result["issuer"])

if __name__=="__main__":
    unittest.main()
