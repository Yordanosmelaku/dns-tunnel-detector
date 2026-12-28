import hashlib
import unittest

import dns_tunnel_detector as d


def rows(names, qtype="A"):
    return [{"client_ip": "10.0.0.8", "query": n, "type": qtype} for n in names]


def encoded(n):
    return [hashlib.sha256(str(i).encode()).hexdigest()[:48] + ".t.example.net" for i in range(n)]


class Tests(unittest.TestCase):
    def test_split_domain(self):
        self.assertEqual(d.split_domain("a.b.example.com."), ("a.b", "example.com"))
        self.assertEqual(d.split_domain("www.bank.com.et"), ("www", "bank.com.et"))
        self.assertEqual(d.split_domain("example.com"), ("", "example.com"))

    def test_tunnel(self):
        hit = d.analyze(rows(encoded(50), "TXT"))[0]
        self.assertEqual((hit["domain"], hit["score"]), ("example.net", 100))

    def test_normal_browsing(self):
        names = ["www.example.com", "mail.example.com", "api.example.com"] * 20
        self.assertEqual(d.analyze(rows(names))[0]["score"], 0)

    def test_filters(self):
        self.assertEqual(d.analyze(rows(encoded(5))), [])
        self.assertEqual(d.analyze(rows(encoded(50)), allow=["example.net"]), [])


if __name__ == "__main__":
    unittest.main()
