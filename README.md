# DNS Tunnel Detector

Finds data hidden inside DNS queries.

Python 3 only, no extra packages.

## What it finds

- Many unique subdomains under one domain
- Long and random-looking names
- Many TXT, NULL, CNAME or MX queries

## Usage

```bash
python3 dns_tunnel_detector.py samples/dns.csv
```

Output with the included sample data:

```
[SCORE 100] 10.0.0.31 -> example.net: 22 queries, 924 characters carried in names
    - 100% of names are unique
    - names are long (average 42 characters)
    - names look random (entropy 3.7)
    - 100% are TXT, NULL, CNAME or MX queries
1 possible tunnel(s)
```

Run the tests with `python3 -m unittest`.

## Good to know

- Some CDNs and security products use long random names. Use `--allow DOMAIN` for the ones you trust.
- Only a short list of two-part suffixes such as `com.et` is built in.

MITRE ATT&CK: T1071.004, T1048
