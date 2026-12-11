#!/usr/bin/env python3
"""The email-identity front: how much of the id-less Rekor corpus rests on a
DNS name that anyone could re-register today?

Two questions, answered separately because they have different answers.

(1) CLASSIFY. data/email_domains.csv is the whole set of e-mail SAN identities in
    the public Rekor census (sql/exp_domains_full.sql). Split it into
      cloud_gsa       - *gserviceaccount.com, a namespace Google owns. The domain
                        cannot lapse, so the domain-expiry attack does not apply.
                        The domains appspot.gserviceaccount.com and
                        developer.gserviceaccount.com belong here: the registrable
                        name is gserviceaccount.com either way.
      provider_tenant - *.onmicrosoft.com, privaterelay.appleid.com, ... A tenant
                        label inside a provider-owned domain. Not re-registrable
                        through a registrar; the tenant-name-reuse question is a
                        different (unmeasured) mechanism, so it is kept separate.
      reserved        - RFC 2606 / RFC 6761 names and malformed strings.
      ordinary        - an ordinary registrable DNS domain. Only these are in scope
                        for the re-registration measurement.

(2) MEASURE. For every ordinary domain, reduce to its registrable name (eTLD+1)
    with the pinned Public Suffix List, then decide registered / available /
    undetermined from two independent registry-side signals:
      DNS   - `dig NS <name>`; NXDOMAIN means the name is not delegated in the
              parent zone.
      RDAP  - the authoritative registry RDAP server from the IANA bootstrap
              (data.iana.org/rdap/dns.json). 404 = registry says no such object.
              Only ~1200 TLDs publish RDAP; .io/.de/.it/.me/.co do not, so a
              generic rdap.org lookup gives false "available" verdicts: rdap.org answers 404
              both for "not registered" and for "I have no server for this TLD".
      WHOIS - port-43, used only for names DNS already called NXDOMAIN, to settle
              the TLDs RDAP cannot.
    A domain is counted as available only with NXDOMAIN *and* a positive registry-side
    "no such domain" from RDAP or WHOIS. Everything else is registered or, when the
    registry would not answer, undetermined (reported, never folded into either).

Read-only. This script performs public RDAP/DNS/WHOIS lookups and nothing else.
It never contacts a registrar, never checks a price, never attempts to acquire a
name.

Input : data/email_domains.csv, data/public_suffix_list_2026-08-03.dat
Output: data/email_front_<date>.json          aggregate, no third-party names
        data/email_front_detail_<date>.json   per-domain verdicts (not included)
Run   : python3 scripts/email_front.py [--date YYYY-MM-DD] [--expiry] [--limit N]
"""
import argparse, concurrent.futures as cf, csv, json, os, re
import subprocess, threading, time, urllib.error, urllib.request

import nak_paths as P

# Identifying User-Agent that declares a research measurement, as in scripts/claimability.py.
UA = ("nak-research/1.0 (academic research measurement; read-only RDAP/DNS)")
PSL_FILE = "public_suffix_list_2026-08-03.dat"

# The denominator for shares of the whole log. Every percentage this script emits
# states its denominator in the key.
REKOR_LOG_ENTRIES = 2311741982          # whole public Rekor log, snapshot 2026-07-30

CLOUD_GSA = ("gserviceaccount.com",)
PROVIDER_TENANT = ("onmicrosoft.com", "privaterelay.appleid.com",
                   "amazonaws.com", "googleusercontent.com", "altostrat.com")
RESERVED_SUFFIX = (".internal", ".local", ".localhost", ".test", ".example",
                   ".invalid", ".home.arpa")
# The RFC 2606 / RFC 6761 reserved names (`test.com` is an ordinary domain and is
# probed like any other).
RESERVED_EXACT = {"example.com", "example.org", "example.net",
                  "localhost", "invalid", "test", "example", "local"}


# ---------------------------------------------------------------- public suffix
class PSL:
    """Public Suffix List, full algorithm (wildcards + ! exceptions)."""

    def __init__(self, path):
        self.rules, self.exceptions = set(), set()
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            if line.startswith("!"):
                self.exceptions.add(line[1:])
            else:
                self.rules.add(line)

    def public_suffix(self, domain):
        labels = domain.split(".")
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if cand in self.exceptions:                       # ! rule: drop one label
                return ".".join(labels[i + 1:])
        best = None
        for i in range(len(labels)):
            tail = labels[i:]
            cand = ".".join(tail)
            wild = ".".join(["*"] + tail[1:]) if len(tail) >= 1 else None
            if cand in self.rules or (wild and wild in self.rules):
                best = cand
                break                                          # longest first
        return best if best is not None else labels[-1]        # unlisted TLD rule

    def registrable(self, domain):
        """eTLD+1, or None when `domain` is itself a public suffix (co.kr, ...)."""
        ps = self.public_suffix(domain)
        if domain == ps:
            return None
        extra = domain[: -(len(ps) + 1)].split(".")
        return extra[-1] + "." + ps


# ---------------------------------------------------------------- classification
def classify(domain):
    if "." not in domain:
        return "reserved"
    if domain == "gserviceaccount.com" or domain.endswith("." + CLOUD_GSA[0]) \
       or domain.endswith(CLOUD_GSA[0]):
        return "cloud_gsa"
    if any(domain == p or domain.endswith("." + p) for p in PROVIDER_TENANT):
        return "provider_tenant"
    if domain in RESERVED_EXACT or domain.endswith(RESERVED_SUFFIX):
        return "reserved"
    return "ordinary"


# ---------------------------------------------------------------- registry probes
def dig_ns(name):
    """('nxdomain'|'delegated'|'noerror_nodata'|'error', raw status)."""
    try:
        out = subprocess.run(["dig", "+time=4", "+tries=2", "+noall", "+comment",
                              "+answer", "+authority", "NS", name],
                             capture_output=True, text=True, timeout=25).stdout
    except Exception:
        return "error", ""
    m = re.search(r"status:\s*([A-Z]+)", out)
    status = m.group(1) if m else ""
    if status == "NXDOMAIN":
        return "nxdomain", status
    if status == "NOERROR":
        has_ns = re.search(rf"^{re.escape(name)}\.\s+\d+\s+IN\s+NS\s", out,
                           re.M | re.I)
        return ("delegated" if has_ns else "noerror_nodata"), status
    return "error", status


_boot_lock = threading.Lock()
_boot = {}


def rdap_bootstrap():
    """TLD -> authoritative RDAP base URL, from the IANA registry."""
    with _boot_lock:
        if _boot:
            return _boot
        req = urllib.request.Request("https://data.iana.org/rdap/dns.json",
                                     headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.load(r)
        for tlds, urls in data["services"]:
            for t in tlds:
                _boot[t.lower()] = urls[0].rstrip("/")
        _boot["_publication"] = data.get("publication", "")
        return _boot


def rdap(name):
    """('notfound'|'found'|'no_rdap_service'|'error', http code)."""
    b = rdap_bootstrap()
    base = b.get(name.rsplit(".", 1)[-1].lower())
    if not base:
        return "no_rdap_service", 0
    req = urllib.request.Request(f"{base}/domain/{name}",
                                 headers={"User-Agent": UA,
                                          "Accept": "application/rdap+json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return ("found" if r.status == 200 else "error"), r.status
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return "notfound", 404
        return "error", e.code
    except Exception:
        return "error", -1


WHOIS_FREE = (r"no match", r"not found", r"no data found", r"no entries found",
              r"nothing found", r"domain not found", r"status:\s*free",
              r"status:\s*available", r"no object found", r"is available for")
WHOIS_TAKEN = (r"creation date", r"created:", r"registrar:", r"registry domain id",
               r"domain name:", r"nserver:", r"status:\s*connect",
               r"status:\s*active", r"registered on")


def whois(name):
    """('notfound'|'found'|'undetermined')."""
    try:
        out = subprocess.run(["whois", name], capture_output=True, text=True,
                             timeout=40).stdout.lower()
    except Exception:
        return "undetermined"
    if not out.strip():
        return "undetermined"
    if any(re.search(p, out) for p in WHOIS_FREE):
        return "notfound"
    if any(re.search(p, out) for p in WHOIS_TAKEN):
        return "found"
    return "undetermined"


def rdap_expiry(name):
    """('YYYY-MM-DD'|None, status) from the registry RDAP `expiration` event.

    Only ~1200 TLDs publish RDAP to the IANA bootstrap; .io/.de/.me/.co/.uk do
    not, so this sub-measurement has its own, smaller denominator and is reported
    with it rather than extrapolated to the whole tail.
    """
    b = rdap_bootstrap()
    base = b.get(name.rsplit(".", 1)[-1].lower())
    if not base:
        return None, "no_rdap_service"
    req = urllib.request.Request(f"{base}/domain/{name}",
                                 headers={"User-Agent": UA,
                                          "Accept": "application/rdap+json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            obj = json.load(r)
    except Exception:
        return None, "error"
    for ev in obj.get("events", []) or []:
        if ev.get("eventAction") == "expiration":
            return (ev.get("eventDate") or "")[:10], "ok"
    return None, "no_expiration_event"


def probe(name):
    """Full verdict for one registrable domain."""
    rec = {"domain": name}
    rec["dns"], rec["dns_status"] = dig_ns(name)
    if rec["dns"] == "delegated":
        rec["verdict"] = "registered"
        rec["evidence"] = "dns_delegated"
        return rec
    if rec["dns"] == "error":
        rec["verdict"] = "undetermined"
        rec["evidence"] = "dns_error"
        return rec
    rec["rdap"], rec["rdap_code"] = rdap(name)
    if rec["rdap"] == "found":
        rec["verdict"], rec["evidence"] = "registered", "rdap_200"
        return rec
    if rec["rdap"] == "notfound" and rec["dns"] == "nxdomain":
        rec["verdict"], rec["evidence"] = "available", "rdap_404+nxdomain"
        return rec
    rec["whois"] = whois(name)
    if rec["whois"] == "found":
        rec["verdict"], rec["evidence"] = "registered", "whois_found"
    elif rec["whois"] == "notfound" and rec["dns"] == "nxdomain":
        rec["verdict"], rec["evidence"] = "available", "whois_notfound+nxdomain"
    else:
        rec["verdict"] = "undetermined"
        rec["evidence"] = f"dns={rec['dns']},rdap={rec['rdap']},whois={rec['whois']}"
    return rec


# ---------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--date", default=time.strftime("%Y-%m-%d"))
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--expiry", action="store_true",
                    help="second pass: RDAP registry expiry of the registered names")
    a = ap.parse_args()

    psl = PSL(P.d(PSL_FILE))
    rows = list(csv.DictReader(open(P.d("email_domains.csv"))))
    for r in rows:
        r["entries"], r["signers"] = int(r["entries"]), int(r["signers"])
    total_entries = sum(r["entries"] for r in rows)

    buckets = {}
    for r in rows:
        buckets.setdefault(classify(r["domain"]), []).append(r)

    def agg(rs):
        return {"domains": len(rs),
                "attestations": sum(r["entries"] for r in rs),
                "signers": sum(r["signers"] for r in rs)}

    # ordinary -> registrable names
    ordinary = buckets.get("ordinary", [])
    reg_map, is_suffix = {}, []
    for r in ordinary:
        reg = psl.registrable(r["domain"])
        if reg is None:                       # the observed name is a public suffix
            is_suffix.append(r)
            continue
        t = reg_map.setdefault(reg, {"observed": [], "attestations": 0, "signers": 0})
        t["observed"].append(r["domain"])
        t["attestations"] += r["entries"]
        t["signers"] += r["signers"]

    names = sorted(reg_map)
    if a.limit:
        names = names[: a.limit]
    print(f"ordinary domains={len(ordinary)}  distinct registrable={len(reg_map)}"
          f"  probing={len(names)}", flush=True)

    cache_path = P.d(f"email_front_cache_{a.date}.json")
    cache = json.load(open(cache_path)) if os.path.exists(cache_path) else {}
    todo = [n for n in names if n not in cache]
    print(f"cached={len(names)-len(todo)} to probe={len(todo)}", flush=True)

    done = 0
    lock = threading.Lock()
    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        for rec in ex.map(probe, todo):
            with lock:
                cache[rec["domain"]] = rec
                done += 1
                if done % 100 == 0:
                    json.dump(cache, open(cache_path, "w"))
                    navail = sum(1 for v in cache.values()
                                 if v["verdict"] == "available")
                    print(f"  probed={done}/{len(todo)} available={navail}",
                          flush=True)
            time.sleep(0.05)                   # politeness
    json.dump(cache, open(cache_path, "w"))

    by_verdict = {}
    for n in names:
        v = cache[n]["verdict"]
        t = by_verdict.setdefault(v, {"domains": 0, "attestations": 0, "signers": 0,
                                      "list": []})
        t["domains"] += 1
        t["attestations"] += reg_map[n]["attestations"]
        t["signers"] += reg_map[n]["signers"]
        t["list"].append(n)

    # -- second pass: registry expiry of the still-registered names -------------
    exp_summary = {"skipped": True}
    if a.expiry:
        regd = by_verdict.get("registered", {}).get("list", [])
        epath = P.d(f"email_front_expiry_{a.date}.json")
        ecache = json.load(open(epath)) if os.path.exists(epath) else {}
        etodo = [n for n in regd if n not in ecache]
        print(f"expiry pass: registered={len(regd)} to probe={len(etodo)}", flush=True)
        with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
            for n, (d_, st) in zip(etodo, ex.map(rdap_expiry, etodo)):
                ecache[n] = {"expiry": d_, "status": st}
        json.dump(ecache, open(epath, "w"))
        today = a.date
        horizon = time.strftime(
            "%Y-%m-%d", time.gmtime(time.mktime(time.strptime(a.date, "%Y-%m-%d"))
                                    + 90 * 86400))
        cov = [n for n in regd if ecache.get(n, {}).get("expiry")]
        past = [n for n in cov if ecache[n]["expiry"] < today]
        soon = [n for n in cov if today <= ecache[n]["expiry"] <= horizon]
        exp_summary = {
            "registered_probed": len(regd),
            "with_rdap_expiry_date": len(cov),
            "coverage_pct_of_registered": round(100 * len(cov) / len(regd), 2)
            if regd else 0.0,
            "no_rdap_service": sum(1 for n in regd
                                   if ecache.get(n, {}).get("status")
                                   == "no_rdap_service"),
            "expiry_already_past": {
                "domains": len(past),
                "attestations": sum(reg_map[n]["attestations"] for n in past)},
            "expiry_within_90_days": {
                "horizon": horizon,
                "domains": len(soon),
                "attestations": sum(reg_map[n]["attestations"] for n in soon)},
            "note": "An expiry date in the past means the registry record has not "
                    "yet been purged (auto-renew grace / redemption). Such a name is "
                    "NOT re-registrable today and is NOT counted as available; it is "
                    "reported only as the near-term flow into the available set.",
        }

    detail = {"date": a.date,
              "registrable_map": {n: reg_map[n] for n in names},
              "probes": {n: cache[n] for n in names}}
    json.dump(detail, open(P.d(f"email_front_detail_{a.date}.json"), "w"), indent=1)

    out = {
        "meta": {
            "generated_by": "scripts/email_front.py",
            "date": a.date,
            "census_snapshot": "public Rekor via BigQuery, 2026-07-30 "
                               "(data/email_domains.csv, sql/exp_domains_full.sql)",
            "psl": PSL_FILE,
            "rdap_bootstrap_publication": rdap_bootstrap().get("_publication", ""),
            "method": "DNS NS (dig) + authoritative-registry RDAP (IANA bootstrap) "
                      "+ port-43 WHOIS. 'available' requires NXDOMAIN AND a positive "
                      "registry-side not-found. Read-only; nothing was registered.",
            "basis": "CENSUS of the ordinary-DNS tail - every registrable name was "
                     "probed, so no sampling error and no confidence interval.",
        },
        "corpus": {
            "email_front_attestations": total_entries,
            "rekor_log_entries": REKOR_LOG_ENTRIES,
            "email_front_pct_of_whole_log": round(
                100 * total_entries / REKOR_LOG_ENTRIES, 4),
            "distinct_email_domains": len(rows),
            "distinct_signer_addresses": sum(r["signers"] for r in rows),
            "denominator_warning":
                "The e-mail front and the GitHub-Actions front (311,581,466) are "
                "DISJOINT. Never divide one by the other. Shares of 'the log' use "
                "the 2,311,741,982-entry whole-log denominator; shares of 'the "
                "e-mail front' use 152,583,354 and say so in the key name.",
        },
        "populations": {k: agg(v) for k, v in sorted(buckets.items())},
        "populations_pct_of_attestations": {
            k: round(100 * sum(r["entries"] for r in v) / total_entries, 4)
            for k, v in sorted(buckets.items())},
        "ordinary_detail": {
            "observed_domains": len(ordinary),
            "observed_is_itself_a_public_suffix": agg(is_suffix),
            "distinct_registrable_names": len(reg_map),
            "probed": len(names),
            "single_signer_observed_domains":
                sum(1 for r in ordinary if r["signers"] == 1),
        },
        "reregistrability": {
            v: {k: t[k] for k in ("domains", "attestations", "signers")}
            for v, t in sorted(by_verdict.items())},
        "available_evidence_breakdown": {},
        "registry_expiry": exp_summary,
        "note_names_withheld": "Per-domain verdicts and the available list name third "
                            "parties and are not released "
                            f"(data/email_front_detail_{a.date}.json).",
    }
    ev = {}
    for n in by_verdict.get("available", {}).get("list", []):
        ev[cache[n]["evidence"]] = ev.get(cache[n]["evidence"], 0) + 1
    out["available_evidence_breakdown"] = ev
    denom = len(names)
    av = by_verdict.get("available", {}).get("domains", 0)
    out["reregistrability"]["available_rate_pct_of_probed"] = round(
        100 * av / denom, 4) if denom else 0.0
    av_att = by_verdict.get("available", {}).get("attestations", 0)
    out["reregistrability"]["available_attestations_pct_of_email_front"] = round(
        100 * av_att / total_entries, 6)
    out["reregistrability"]["available_attestations_pct_of_whole_log"] = round(
        100 * av_att / REKOR_LOG_ENTRIES, 8)
    ord_att = sum(r["entries"] for r in ordinary)
    out["ordinary_detail"]["attestations_pct_of_email_front"] = round(
        100 * ord_att / total_entries, 4)
    out["ordinary_detail"]["attestations_pct_of_whole_log"] = round(
        100 * ord_att / REKOR_LOG_ENTRIES, 5)

    json.dump(out, open(P.d(f"email_front_{a.date}.json"), "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
