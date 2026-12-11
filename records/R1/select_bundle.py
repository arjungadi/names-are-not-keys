import json, sys, base64
# usage: select_bundle.py <multi-attestation.jsonl>  -> prints the slsa provenance line with tlogEntries
best=None
for line in open(sys.argv[1]):
    line=line.strip()
    if not line: continue
    try: b=json.loads(line)
    except Exception: continue
    env=b.get("dsseEnvelope")
    if not env: continue
    try: pl=json.loads(base64.b64decode(env["payload"]))
    except Exception: continue
    if pl.get("predicateType")=="https://slsa.dev/provenance/v1" and b.get("verificationMaterial",{}).get("tlogEntries"):
        print(json.dumps(b)); sys.exit(0)
sys.exit(3)
