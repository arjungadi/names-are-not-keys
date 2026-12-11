#!/bin/bash
export PATH=/home/ubuntu/nak/bin:$PATH
cd ~/nak/R3
echo "nak-r3-smoke" > fulcio-smoke/blob.txt
for id in P S; do
  echo "--- sign-blob $id (new bundle format) ---"
  cosign sign-blob --fulcio-url=http://127.0.0.1:8080 \
    --identity-token="$(cat tokens/token-$id.jwt)" --tlog-upload=false --yes \
    --bundle fulcio-smoke/$id.bundle --new-bundle-format \
    fulcio-smoke/blob.txt 2>&1 | tail -2
done
echo "=== decode certs from bundles: SAN + .1.17 ==="
~/nak/venv/bin/python - <<'PY'
import json,base64
from cryptography import x509
for id in ("P","S"):
    b=json.load(open(f"fulcio-smoke/{id}.bundle"))
    raw=b["verificationMaterial"]["certificate"]["rawBytes"]
    der=base64.b64decode(raw)
    c=x509.load_der_x509_certificate(der)
    san=c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    uris=[u.value if hasattr(u,"value") else str(u) for u in san]
    try:
        import pyasn1.codec.der.decoder as d
        v=c.extensions.get_extension_for_oid(x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.17")).value.value
        owner=str(d.decode(v)[0])
    except Exception as ex:
        owner=f"ERR {ex}"
    open(f"fulcio-smoke/cert-{id}.pem","wb").write(c.public_bytes(__import__("cryptography").hazmat.primitives.serialization.Encoding.PEM))
    print(f"{id}: SAN={san.get_values_for_type(x509.UniformResourceIdentifier)}  .1.17_owner_id={owner}")
PY
echo "=== SAN identical? .1.17 differ? ==="
