"""Endpoint configuration parity (synthetic only; no DNS/TLS operations)."""
import os
import ipaddress
import random
import unittest
from unittest.mock import patch
import cybwatch
from native_policy import NativePolicy, library_path

VALID_ENDPOINTS = [
    ("Example.COM.", 443, ("example.com", 443)),
    (" localhost ", "00443", ("localhost", 443)),
    ("1.example.test", "+1", ("1.example.test", 1)),
    ("xn--e1afmkfd.xn--p1ai", 65535, ("xn--e1afmkfd.xn--p1ai", 65535)),
    ("192.0.2.1.", 443, ("192.0.2.1", 443)),
    ("2001:DB8:0:0:0:0:0:1", "4_43", ("2001:db8::1", 443)),
    ("2001:0:0:1:0:0:1:1", 443, ("2001::1:0:0:1:1", 443)),
    ("::ffff:192.0.2.4", 443, (str(ipaddress.IPv6Address("::ffff:c000:204")), 443)),
    ("::ffff:c000:204%LocalIF", 443, (str(ipaddress.IPv6Address("::ffff:c000:204%LocalIF")), 443)),
    ("::192.0.2.4", 443, ("::c000:204", 443)),
    ("FE80::1%LocalIF_1", 8443, ("fe80::1%LocalIF_1", 8443)),
    ("::", 443, ("::", 443)),
    ("0x", 443, ("0x", 443)),
    ("a"*63+"."+"b"*63+"."+"c"*63+"."+"d"*61, 443,
     ("a"*63+"."+"b"*63+"."+"c"*63+"."+"d"*61,443)),
]
INVALID_ENDPOINTS = [
    ("",443), (" ",443), ("a\x00b",443), ("a\x7fb",443), ("a\t",443),
    ("https://example.test",443), ("a.test/path",443), ("a@test",443),
    ("-a.test",443), ("a-.test",443), ("a..test",443), ("a.test..",443),
    ("a"*64+".test",443), ("a"*254,443), ("127.1",443), ("2130706433",443),
    ("0177.0.0.1",443), ("0x7f.0x0.0x0.0x1",443), ("999.999.999.999",443),
    ("192.0.2.01",443), ("0x7f000001",443), ("[::1]",443),
    ("::ffff:192.00.2.4",443), (":::",443), ("fe80::1%",443),
    ("fe80::1%if/bad",443), ("fe80::1%a%b",443), ("fe80::1%"+"x"*33,443),
    ("192.0.2.1%if",443), ("example.test",False), ("example.test",None),
    ("example.test",0), ("example.test",-1), ("example.test",65536),
    ("example.test","nonsense"), ("example.test","4.43"), ("example.test",443.0),
    ("example.test",10**100), ("example.test","+"+"9"*100),
]


class EndpointGuardTest(unittest.TestCase):
    def test_reference_authority_for_rejected_and_accepted(self):
        class Fake:
            def __init__(self):
                self.calls=[]
                self.active=True
            def guarded(self,reference,call):
                self.calls.append(reference)
                candidate=call()
                return reference  # stand-in for the guarded backend
            def normalize_ascii(self,*unused):
                return ("wrong.test", 443)
        native=Fake()
        with patch.object(cybwatch, "RUST_POLICY", native):
            self.assertEqual(cybwatch.normalize("example.test",443), ("example.test",443))
            with self.assertRaises(ValueError):
                cybwatch.normalize("https://example.test",443)
            self.assertEqual(cybwatch.normalize("пример.рф",443), ("xn--e1afmkfd.xn--p1ai",443))
        self.assertEqual(native.calls, [("example.test",443), None])


class NativeEndpointParityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not library_path().exists() and os.environ.get("CYBWATCH_REQUIRE_RUST_TESTS") != "1":
            raise unittest.SkipTest("Rust preview library not built.")
    def setUp(self):
        self.native = NativePolicy()

    def test_examples_rejections_and_wrappers(self):
        with patch.object(cybwatch, "RUST_POLICY", self.native):
            for host, port, expected in VALID_ENDPOINTS:
                self.assertEqual(self.native.normalize_ascii(host,port),expected)
                self.assertEqual(cybwatch.normalize(host,port),expected)
            for host, port in INVALID_ENDPOINTS:
                with self.assertRaises(ValueError) as reference:
                    cybwatch.normalize_reference(host,port)
                self.assertIsNone(self.native.normalize_ascii(host,port), (host,port))
                with self.assertRaises(ValueError) as actual:
                    cybwatch.normalize(host,port)
                self.assertEqual(str(actual.exception),str(reference.exception))
            self.assertEqual(cybwatch.normalize("пример.рф"),
                             ("xn--e1afmkfd.xn--p1ai",443))
            for bad in ["straße.test","а\u200d.test"]:
                with self.assertRaises(ValueError):
                    cybwatch.normalize(bad)
        self.assertTrue(self.native.active)

    def test_generated_differential_cases(self):
        # A deterministic mixture of valid IPs, DNS labels, near-invalid
        # labels and numeric aliases. No calls to the system resolver.
        rng = random.Random(20261229)
        count=0
        with patch.object(cybwatch, "RUST_POLICY", self.native):
            hosts=[]
            for _ in range(250):
                n=rng.randrange(2**128)
                v6=ipaddress.IPv6Address(n)
                hosts.extend([str(v6),v6.exploded.upper(),
                              str(v6)+"%Local_1",str(ipaddress.IPv4Address(rng.randrange(2**32)))])
            for i in range(250):
                label="".join(rng.choice("abcXYZ012-") for _ in range(rng.randrange(1,65)))
                hosts.extend([label+".test","0x"+format(i,"x")+".01",
                              "a"+label+"-"," "+label+".TEST. "])
            for host in hosts:
                port=rng.choice([443,"+8443","4_43"," 443 ",0,65536])
                try:
                    expected=cybwatch.normalize_reference(host,port)
                except ValueError:
                    expected=None
                self.assertEqual(self.native.normalize_ascii(host,port),expected,(host,port))
                if expected is None:
                    with self.assertRaises(ValueError):
                        cybwatch.normalize(host,port)
                else:
                    self.assertEqual(cybwatch.normalize(host,port),expected)
                count+=1
        self.assertEqual(count,2000)
        self.assertTrue(self.native.active)

    def test_store_import_reload_uses_native(self):
        from pathlib import Path
        import tempfile
        native=self.native
        with tempfile.TemporaryDirectory() as tmp, patch.object(cybwatch,"RUST_POLICY",native):
            path=Path(tmp)/"targets.json"
            with patch.object(native,"normalize_ascii",wraps=native.normalize_ascii) as calls:
                store=cybwatch.Store(path)
                item=store.add({"host":"EXAMPLE.TEST.", "port":"8443"})
                self.assertEqual((item["host"],item["port"]),("example.test",8443))
                config={"format":"cybwatch-targets","schema_version":1,"demo":False,
                        "targets":[{"host":"FE80::1%LocalIF","port":443,"label":"",
                                    "warn_days":30,"paused":True}]}
                store.import_config(config)
                old=path.read_bytes()
                with self.assertRaises(ValueError):
                    store.add({"host":"127.1"})
                self.assertEqual(path.read_bytes(),old)
                restored=cybwatch.Store(path)
                self.assertEqual([x["host"] for x in restored.list()],
                                 ["example.test","fe80::1%LocalIF"])
                self.assertGreaterEqual(calls.call_count,5)
        self.assertTrue(native.active)
