#!/usr/bin/env python3
"""Three-signal claimability probe for freed GitHub signing identities.

S1 (already in census): api.github.com/users/<n> == 404  -> DANGLING_404
S2 web:    github.com/<n>            200 -> LIVE
                                     302 -> /enterprises/<e>/sso -> LIVE_EMU  (census false positive)
                                     404 -> absent
S3 signup: github.com/signup_check/username?value=<n>
                                     200 -> name AVAILABLE  (claimable)
                                     422 -> name not available (GitHub-reserved, or registered to a
                                            suspended/invisible account) -> not claimable

All requests are unauthenticated read-only GETs against public endpoints; no account is created.
"""
import json, re, sys, time, urllib.request, urllib.parse, urllib.error
from concurrent.futures import ThreadPoolExecutor

# Identifying User-Agent that declares a research measurement.
UA = ("nak-research/1.0 (academic research measurement; identity-mutability census)")
H = {"User-Agent": UA, "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9"}


def get(url, redirect=False):
    class NR(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    op = urllib.request.build_opener() if redirect else urllib.request.build_opener(NR)
    req = urllib.request.Request(url, headers=H)
    try:
        r = op.open(req, timeout=30)
        return r.status, r.headers.get("Location", ""), r.read(2000).decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location", ""), e.read(2000).decode(errors="replace")
    except Exception as e:
        return -1, "", str(e)


BACKOFF = [5, 15, 30, 60, 90]


def probe(name):
    out = {"name": name}
    for attempt in range(6):
        c, loc, _ = get("https://github.com/" + urllib.parse.quote(name))
        if c in (200, 301, 302, 404):
            break
        time.sleep(BACKOFF[min(attempt, len(BACKOFF) - 1)])
    out["web"] = c
    out["web_loc"] = loc
    if c == 200:
        out["live"] = "LIVE"
    elif c in (301, 302) and "/enterprises/" in loc:
        out["live"] = "LIVE_EMU"
        m = re.search(r"/enterprises/([^/]+)/", loc)
        out["enterprise"] = m.group(1) if m else ""
    elif c in (301, 302):
        out["live"] = "REDIRECT_OTHER"
    elif c == 404:
        out["live"] = "ABSENT"
    else:
        out["live"] = "ERR"

    for attempt in range(6):
        c2, _, body = get("https://github.com/signup_check/username?value=" + urllib.parse.quote(name))
        if c2 in (200, 422):
            break
        time.sleep(BACKOFF[min(attempt, len(BACKOFF) - 1)])
    out["signup"] = c2
    if c2 == 200:
        out["claimable"] = "AVAILABLE"
    elif c2 == 422:
        out["claimable"] = "NOT_AVAILABLE"
        out["signup_msg"] = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body)).strip()[:160]
    else:
        out["claimable"] = "ERR"
    return out


def main():
    names = [l.strip() for l in open(sys.argv[1]) if l.strip()]
    outpath = sys.argv[2]
    workers = int(sys.argv[3]) if len(sys.argv) > 3 else 4
    done = set()
    try:
        for l in open(outpath):
            done.add(json.loads(l)["name"])
    except FileNotFoundError:
        pass
    todo = [n for n in names if n not in done]
    print(f"{len(done)} done, {len(todo)} to probe, workers={workers}", flush=True)
    t0 = time.time()
    with open(outpath, "a") as fh, ThreadPoolExecutor(workers) as ex:
        for i, r in enumerate(ex.map(probe, todo), 1):
            fh.write(json.dumps(r) + "\n")
            if i % 100 == 0:
                fh.flush()
                el = time.time() - t0
                print(f"  {i}/{len(todo)}  {el:.0f}s  {i/el:.1f}/s", flush=True)
    print("done", time.time() - t0, flush=True)


if __name__ == "__main__":
    main()
