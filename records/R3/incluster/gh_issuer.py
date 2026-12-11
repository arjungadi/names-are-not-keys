# Local GitHub-Actions-shaped OIDC issuer for the R3 in-cluster reproduction.
# Serves discovery + JWKS and mints two tokens whose job_workflow_ref (=> SAN) is byte-identical
# but whose repository_owner_id (=> Fulcio .1.17) differs: P=100001 (predecessor), S=100002 (successor).
import json, sys, time, base64, http.server
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
ISS = "http://127.0.0.1:8100"; OUT = sys.argv[1]
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pub = key.public_key().public_numbers()
b64 = lambda i: base64.urlsafe_b64encode(i.to_bytes((i.bit_length()+7)//8, "big")).rstrip(b"=").decode()
JWKS = {"keys": [{"kty":"RSA","kid":"gh1","use":"sig","alg":"RS256","n":b64(pub.n),"e":b64(pub.e)}]}
DISC = {"issuer":ISS,"jwks_uri":ISS+"/jwks","id_token_signing_alg_values_supported":["RS256"],
        "response_types_supported":["id_token"],"subject_types_supported":["public"],
        "authorization_endpoint":ISS+"/authorize"}
REPO = "nak-demo/pkg"
JWF  = "nak-demo/pkg/.github/workflows/attest.yml@refs/heads/main"  # identical for P and S -> identical SAN
def mint(name, owner, owner_id, repo_id):
    now = int(time.time())
    c = {"iss":ISS,"aud":"sigstore","sub":f"repo:{REPO}:ref:refs/heads/main","iat":now,"nbf":now-5,"exp":now+3000,
         "jti":f"jti-{name}-{now}","ref":"refs/heads/main","sha":"a"*40,"repository":REPO,
         "repository_owner":owner,"repository_owner_id":owner_id,"repository_id":repo_id,
         "run_id":"1","run_attempt":"1","repository_visibility":"public","runner_environment":"github-hosted",
         "actor_id":owner_id,"actor":owner,"workflow":"attest","event_name":"push","ref_type":"branch",
         "workflow_ref":f"{REPO}/.github/workflows/attest.yml@refs/heads/main","workflow_sha":"a"*40,
         "job_workflow_ref":JWF,"job_workflow_sha":"a"*40,"enterprise":"","environment":""}
    open(f"{OUT}/token-{name}.jwt","w").write(jwt.encode(c,key,algorithm="RS256",headers={"kid":"gh1"}))
    open(f"{OUT}/claims-{name}.json","w").write(json.dumps(c,indent=1))
mint("P","nak-demo","100001","200001")   # predecessor owner
mint("S","nak-demo","100002","200002")   # re-registrant: same repo path, new owner account -> new owner_id
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        body={"/.well-known/openid-configuration":DISC,"/jwks":JWKS}.get(self.path)
        self.send_response(200 if body else 404); self.send_header("Content-Type","application/json"); self.end_headers()
        self.wfile.write(json.dumps(body or {}).encode())
print("gh-issuer up on", ISS); http.server.HTTPServer(("127.0.0.1",8100),H).serve_forever()
