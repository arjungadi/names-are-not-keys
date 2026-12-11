#!/usr/bin/env python3
# Local OIDC issuer for the handover lab. Serves discovery and JWKS on 127.0.0.1:8098 and writes
# GitHub-Actions-shaped ID tokens for four principals. All names and ids are placeholders.
import json, sys, time, base64, http.server
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
ISS = "http://127.0.0.1:8098"; OUT = sys.argv[1]
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pub = key.public_key().public_numbers()
b64 = lambda i: base64.urlsafe_b64encode(i.to_bytes((i.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()
JWKS = {"keys": [{"kty": "RSA", "kid": "lab", "use": "sig", "alg": "RS256", "n": b64(pub.n), "e": b64(pub.e)}]}
DISC = {"issuer": ISS, "jwks_uri": ISS + "/jwks", "id_token_signing_alg_values_supported": ["RS256"],
        "response_types_supported": ["id_token"], "subject_types_supported": ["public"], "authorization_endpoint": ISS + "/a"}
PRINCIPALS = {  # name, owner, owner id, repo id
    "P":  ("lab-org", "1001", "2001"),
    "Pr": ("lab-org-renamed", "1001", "2001"),
    "S":  ("lab-org", "1002", "2002"),
    "X":  ("other-org", "1003", "2003"),
}
for tag, (owner, oid, rid) in PRINCIPALS.items():
    now = int(time.time()); repo = f"{owner}/pkg"; wf = f"{repo}/.github/workflows/release.yml@refs/heads/main"
    c = {"iss": ISS, "aud": "sigstore", "iat": now, "nbf": now - 5, "exp": now + 3000,
         "sub": f"repo:{repo}:ref:refs/heads/main", "repository": repo, "repository_owner": owner,
         "repository_owner_id": oid, "repository_id": rid, "repository_visibility": "public",
         "job_workflow_ref": wf, "job_workflow_sha": "0" * 40, "workflow_ref": wf, "workflow_sha": "0" * 40,
         "workflow": "release", "ref": "refs/heads/main", "sha": "0" * 40, "event_name": "push",
         "run_id": "1", "run_attempt": "1", "runner_environment": "github-hosted", "environment": ""}
    open(f"{OUT}/token-{tag}.jwt", "w").write(jwt.encode(c, key, algorithm="RS256", headers={"kid": "lab"}))
    open(f"{OUT}/claims-{tag}.json", "w").write(json.dumps(c, indent=1))
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = {"/.well-known/openid-configuration": DISC, "/jwks": JWKS}.get(self.path)
        self.send_response(200 if body else 404); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps(body or {}).encode())
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 8098), H).serve_forever()
