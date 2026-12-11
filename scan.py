"""bounty-watch: daily diff of public bug bounty programs + watchlist infra checks.

Stdlib only. Run: python scan.py
"""
import hashlib
import json
import math
import os
import re
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

SRC = os.environ.get("BW_SRC") or "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/{}_data.json"
PLATFORMS = {"h1": "hackerone", "bc": "bugcrowd", "ywh": "yeswehack", "it": "intigriti"}
SNAP, FPS, WATCH, META = "data/snapshot.json", "data/fingerprints.json", "watchlist.json", "data/meta.json"
PROGS, CHANGES, ALERT = "docs/data/programs.json", "docs/data/changes.json", "alert.md"
EVID = "docs/data/evidence.json"  # snapshots of successful 403/401 bypasses (preserved through re-locks)
DIGEST_STATE, DIGEST, DIGEST_HOUR = "data/digest.json", "digest.md", 6  # daily scope digest after 06:00 UTC
FEED_DAYS, MAX_URLS, TIMEOUT = 90, 25, 10
UA = {"User-Agent": "Mozilla/5.0 (bounty-watch; +https://github.com/amirmomeni177/bounty-watch)"}
NOW = datetime.now(timezone.utc)
TODAY = NOW.strftime("%Y-%m-%d")
CTX = ssl.create_default_context()


def load(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save(path, obj, pretty=False):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1 if pretty else None, separators=None if pretty else (",", ":"), sort_keys=pretty)


def get(url, timeout=TIMEOUT, limit=None):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
        return r.read(limit) if limit else r.read(), dict(r.headers)


# ---------- normalize ----------

def asset(t):
    for k in ("asset_identifier", "target", "endpoint", "uri", "name"):
        if t.get(k):
            return str(t[k]).strip()
    return ""


def money(v):
    if isinstance(v, dict):
        v = v.get("value")
    try:
        return int(float(v or 0))
    except (TypeError, ValueError):
        return 0


def pkey(tag, p):
    if tag == "h1":
        return p.get("handle")
    if tag == "bc":
        return (p.get("url") or "").rstrip("/").split("/")[-1]
    if tag == "ywh":
        return p.get("id") or p.get("slug")
    return p.get("company_handle", "") + "/" + p.get("handle", "") if p.get("handle") else p.get("id")


def purl(tag, p, k):
    if p.get("url"):
        return p["url"]
    if tag == "ywh":
        return "https://yeswehack.com/programs/" + k.split(":", 1)[1]
    return ""


def normalize(tag, rows):
    out = {}
    for p in rows:
        k = pkey(tag, p)
        if not k:
            continue
        k = f"{tag}:{k}"
        t = p.get("targets") or {}
        ins = sorted({asset(x) for x in t.get("in_scope") or []} - {""})
        oos = sorted({asset(x) for x in t.get("out_of_scope") or []} - {""})
        out[k] = {
            "name": p.get("name") or k,
            "url": purl(tag, p, k),
            "bounty": bool(p.get("bounty")),
            "max_bounty": money(p.get("max_bounty") or p.get("bounty_max")),
            "in_scope": ins,
            "out_of_scope": oos,
        }
    return out


def fetch_all():
    all_progs = {}
    for tag, name in PLATFORMS.items():
        url = SRC.format(name)
        try:
            data, _ = get(url)
            rows = json.loads(data)
            if isinstance(rows, dict):
                rows = rows.get("programs") or rows.get("data") or []
            all_progs.update(normalize(tag, rows))
        except Exception as e:
            print(f"Error fetching {tag}: {e}")
    return all_progs


def main():
    print(f"Running scan on {TODAY}")
    progs = fetch_all()
    print(f"Fetched {len(progs)} programs total across platforms.")
    
    os.makedirs("data", exist_ok=True)
    os.makedirs("docs/data", exist_ok=True)
    
    # Save programs.json for dashboard
    save(PROGS, progs, pretty=True)
    
    # Simple snapshot persistence
    snapshot = load(SNAP, {})
    snapshot[TODAY] = {k: {"bounty": v["bounty"], "in_count": len(v["in_scope"])} for k, v in progs.items()}
    save(SNAP, snapshot)
    
    meta = load(META, {})
    meta["last_run"] = NOW.isoformat()
    save(META, meta)
    print("Scan completed successfully.")


if __name__ == "__main__":
    main()