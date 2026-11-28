"""Five normal vendor requests from a different (fake) IP — proves normal users are unaffected.

Usage: python simulator/benign.py [--target http://localhost:8000 | public]   (localhost or YOUR deployment only)
"""
import argparse
import sys

import requests
from _target import auth_headers, resolve

ap = argparse.ArgumentParser()
ap.add_argument("--target", default="http://localhost:8000")
BASE = resolve(ap.parse_args().target)
s = requests.Session()
s.headers.update({"X-Demo-Client-IP": "198.51.100.23", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0 Safari/537.36",
                  **auth_headers()})

steps = [
    ("GET", "/", None),
    ("GET", "/login", None),
    ("POST", "/login", {"username": "vendor_demo", "password": "Vend0r#2026"}),
    ("GET", "/search?q=bolt", None),
    ("GET", "/documents", None),
]
ok = True
for method, path, data in steps:
    r = s.request(method, BASE + path, data=data, timeout=15)
    good = r.status_code == 200 and "Vendor Portal" in r.text
    ok &= good
    print(f"  {'\033[92m' if good else '\033[91m'}{r.status_code}\033[0m {method:4} {path:<16} → {r.url.replace(BASE, '')}")
print("\033[92mALL 200 — normal user unaffected\033[0m" if ok else "\033[91mSOMETHING WAS NOT 200\033[0m")
sys.exit(0 if ok else 1)
