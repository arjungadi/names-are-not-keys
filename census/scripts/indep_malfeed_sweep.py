#!/usr/bin/env python3
"""Independent malicious-corpus sweep (2026-08-03): does a second, non-OSV curated malware
corpus flag any package published under a freed or provably re-registered GitHub *signing*
identity?

Unlike an OSV lookup, this corpus (Datadog's public malicious-software-packages-dataset) lists a
package whether or not an advisory was written for it, so it tests whether OSV coverage limits the
null result.

Sets, each with a stated denominator:
  A  packages whose provenance points at a now-freed signing identity      (freed_pkgs.csv)
  B  packages under the 86 provably re-registered identities  (rereg_correct ∩ consumed_names)
  C  distinct transitive downstream dependents                       (freed_dep_edges.csv)
  CTL positive control: the 13 known-malicious packages the 2026-08-01 OSV sweep found.
      CTL measures this corpus's recall on our own ground truth; a null in A/B/C is
      informative only if CTL is non-empty.

Read-only public HTTPS fetch of two JSON manifests. No authentication. Nothing is written
to any third-party system. Manifest sha256s are recorded in the output so the run pins to
the exact upstream bytes it saw.
"""
import csv, hashlib, json, re, urllib.request

import nak_paths as P

BASE = ("https://raw.githubusercontent.com/DataDog/"
        "malicious-software-packages-dataset/main/samples/%s/manifest.json")
UA = {"User-Agent": "nak-research/1.0 (academic measurement; read-only)"}
ECO = {"NPM": "npm", "PYPI": "PyPI", "RUBYGEMS": "RubyGems"}


def norm(eco, name):
    """Registry-canonical form, so a match is a real match and not a case artifact.
    PyPI: PEP 503 (lowercase, runs of -_. collapse to -). npm: lowercase."""
    n = name.strip()
    return re.sub(r"[-_.]+", "-", n.lower()) if eco == "PyPI" else n.lower()


def fetch(eco_dir):
    with urllib.request.urlopen(urllib.request.Request(BASE % eco_dir, headers=UA),
                                timeout=60) as r:
        raw = r.read()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


pypi_doc, pypi_sha = fetch("pypi")
npm_doc, npm_sha = fetch("npm")
# name -> version list, or None meaning "every version of this package is malicious"
CORPUS = {"PyPI": {norm("PyPI", k): v for k, v in pypi_doc.items()},
          "npm": {norm("npm", k): v for k, v in npm_doc.items()}}
print(f"corpus: PyPI={len(CORPUS['PyPI'])} npm={len(CORPUS['npm'])} names", flush=True)


def dedup(rows):
    out, seen = [], set()
    for k in rows:
        if k[0] and k not in seen:
            seen.add(k); out.append(k)
    return out


set_a = dedup((ECO.get(r["System"].strip().upper()), r["Name"].strip())
              for r in csv.DictReader(open(P.d("freed_pkgs.csv"))))

rr = {r["san_owner"] for r in csv.DictReader(open(P.d("rereg_correct.csv")))
      if int(r["self_ids_count"]) > 1}
owners_of, set_b_rows = {}, []
for r in csv.DictReader(open(P.d("consumed_names.csv"))):
    k = (ECO.get(r["System"].strip().upper()), r["Name"].strip())
    if not k[0]:
        continue
    owners_of.setdefault(k, set()).add(r["src_owner"])
    if r["src_owner"] in rr:
        set_b_rows.append(k)
set_b = dedup(set_b_rows)

set_c = dedup((ECO.get(r["dep_system"].strip().upper()), r["dep_name"].strip())
              for r in csv.DictReader(open(P.d("freed_dep_edges.csv"))))

ctl = dedup((h["ecosystem"], h["name"]) for h in
            json.load(open(P.d("osv_resweep_2026-08-01.json")))["freed_pkgs_MAL"])


def sweep(pkgs, label):
    hits, skipped = [], 0
    for eco, name in pkgs:
        if eco not in CORPUS:                     # RubyGems: corpus has no such set
            skipped += 1
            continue
        key = norm(eco, name)
        if key in CORPUS[eco]:
            hits.append({"ecosystem": eco, "name": name,
                         "malicious_versions": CORPUS[eco][key] or "ALL",
                         "signing_owners": sorted(owners_of.get((eco, name), []))})
    print(f"{label}: denominator={len(pkgs)} queried={len(pkgs)-skipped} "
          f"not_covered_by_corpus={skipped} HITS={len(hits)}", flush=True)
    return {"denominator": len(pkgs), "queried": len(pkgs) - skipped,
            "skipped_ecosystem_unsupported": skipped, "hits": hits}


out = {
    "run_date": "2026-08-03",
    "instrument": "DataDog/malicious-software-packages-dataset name manifests (npm, PyPI)",
    "source": BASE % "{npm|pypi}",
    "manifest_sha256": {"pypi": pypi_sha, "npm": npm_sha},
    "corpus_size": {"PyPI": len(CORPUS["PyPI"]), "npm": len(CORPUS["npm"])},
    "set_A_freed_identity_packages": sweep(set_a, "SET A freed-identity packages"),
    "set_B_rereg86_packages": sweep(set_b, "SET B 86 re-registered identities"),
    "set_C_downstream_dependents": sweep(set_c, "SET C downstream dependents"),
    "set_CTL_positive_control": sweep(ctl, "CTL positive control (13 known MAL)"),
}
# This writes the full file. The per-package rows identify third-party packages and signing-owner
# accounts, so only the counts-only aggregate is released, as data/indep_malfeed_sweep_2026-08-03.json.
json.dump(out, open(P.d("indep_malfeed_sweep_2026-08-03.json"), "w"), indent=1)
print("\nwrote", P.d("indep_malfeed_sweep_2026-08-03.json"))
