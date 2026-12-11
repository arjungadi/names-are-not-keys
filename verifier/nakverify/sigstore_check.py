"""Full Sigstore verification with no identity policy, to show that a rejection is due to the policy alone."""
import json


class _PassThrough:
    def verify(self, cert):
        return None


def crypto_only(docs, trusted_root_path):
    from sigstore.models import Bundle, TrustedRoot
    from sigstore.verify import Verifier
    v = Verifier(trusted_root=TrustedRoot.from_file(trusted_root_path))
    out = []
    for i, doc in enumerate(docs):
        try:
            ptype, _ = v.verify_dsse(Bundle.from_json(json.dumps(doc).encode()), _PassThrough())
            out.append({"index": i, "crypto": "PASS", "payload_type": ptype})
        except Exception as e:
            out.append({"index": i, "crypto": "FAIL", "error": f"{type(e).__name__}: {e}"})
    return out
