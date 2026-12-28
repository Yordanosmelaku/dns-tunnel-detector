#!/usr/bin/env python3
"""DNS Tunnel Detector - find data hidden inside DNS queries.

Input: CSV with timestamp,client_ip,query,type.
Groups queries by client and parent domain, then scores how much they look like a tunnel.
"""
import argparse
import csv
import math
from collections import Counter, defaultdict

# Common two-part suffixes. For full accuracy, use the Public Suffix List instead.
TWO_PART = {"co.uk", "org.uk", "ac.uk", "com.et", "gov.et", "edu.et", "org.et", "com.au", "co.za", "co.ke", "com.br", "co.jp", "co.in"}
TUNNEL_TYPES = {"TXT", "NULL", "CNAME", "MX"}


def split_domain(query):
    """'a.b.example.com' -> ('a.b', 'example.com')"""
    labels = query.rstrip(".").lower().split(".")
    size = 3 if ".".join(labels[-2:]) in TWO_PART else 2
    return ".".join(labels[:-size]), ".".join(labels[-size:])


def entropy(text):
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0.0


def analyze(rows, min_queries=20, allow=()):
    groups = defaultdict(list)
    for r in rows:
        sub, parent = split_domain(r["query"])
        if sub and parent not in allow and not parent.endswith("in-addr.arpa") and not parent.endswith("ip6.arpa"):
            groups[r["client_ip"], parent].append((sub, r["type"].upper()))
    out = []
    for (client, parent), items in groups.items():
        if len(items) < min_queries:
            continue
        subs = [s for s, _ in items]
        unique = len(set(subs)) / len(subs)
        length = sum(map(len, subs)) / len(subs)
        ent = sum(entropy(s.replace(".", "")) for s in subs) / len(subs)
        odd_types = sum(t in TUNNEL_TYPES for _, t in items) / len(items)
        checks = [(30, unique >= 0.9, f"{unique:.0%} of names are unique"),
                  (30, length >= 30, f"names are long (average {length:.0f} characters)"),
                  (25, ent >= 3.5, f"names look random (entropy {ent:.1f})"),
                  (15, odd_types >= 0.5, f"{odd_types:.0%} are TXT, NULL, CNAME or MX queries")]
        score = sum(points for points, ok, _ in checks if ok)
        out.append({"client": client, "domain": parent, "queries": len(items), "score": score,
                    "bytes_in_names": sum(map(len, subs)), "reasons": [text for _, ok, text in checks if ok]})
    return sorted(out, key=lambda r: -r["score"])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("log")
    p.add_argument("--min-score", type=int, default=60)
    p.add_argument("--min-queries", type=int, default=20)
    p.add_argument("--allow", action="append", default=[], metavar="DOMAIN", help="known good domain (repeatable)")
    a = p.parse_args()
    with open(a.log, newline="") as f:
        hits = [r for r in analyze(csv.DictReader(f), a.min_queries, a.allow) if r["score"] >= a.min_score]
    for r in hits:
        print(f"[SCORE {r['score']}] {r['client']} -> {r['domain']}: {r['queries']} queries, "
              f"{r['bytes_in_names']} characters carried in names")
        for reason in r["reasons"]:
            print(f"    - {reason}")
    print(f"{len(hits)} possible tunnel(s)")


if __name__ == "__main__":
    main()
