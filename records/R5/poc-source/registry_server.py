#!/usr/bin/env python3
"""
Minimal faithful implementation of the OpenTofu (Terraform) Provider Registry Protocol
over HTTPS, for the Names-Are-Not-Keys key-substitution PoC. Local, self-owned only.

It implements exactly the endpoints a stock `tofu init` hits when installing a provider
from a custom registry host:
  - GET /.well-known/terraform.json              (service discovery)
  - GET /v1/providers/<ns>/<type>/versions       (version listing)
  - GET /v1/providers/<ns>/<type>/<ver>/download/<os>/<arch>
        -> returns download_url, shasums_url, shasums_signature_url, shasum,
           and signing_keys.gpg_public_keys[] -- the GPG key(s) the
           client will trust, keyed purely on the mutable <ns> string.
  - GET /dist/<file>                             (serves the zip / SHASUMS / .sig)

The set of published versions and which GPG key signs each is read fresh from
registry_state.json on EVERY request, so the "namespace re-registration" (swap the
trusted key under the same namespace) needs only an edit of that file -- exactly the
mutation OpenTofu's one-time-membership model permits after re-registration.
"""
import json, os, ssl, sys, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.expanduser("/home/nak/tofu-poc/registry")
DIST = os.path.join(BASE, "dist")
STATE = os.path.join(BASE, "registry_state.json")
LOG = os.path.expanduser("/home/nak/tofu-poc/evidence/registry_access.log")
HOST = "registry.nak.local"

NAMESPACE = "nak-corp"
TYPE = "demo"


def load_state():
    with open(STATE) as f:
        return json.load(f)


def logline(msg):
    ts = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(LOG, "a") as f:
        f.write(f"{ts} {msg}\n")


class H(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass  # we do our own logging

    def do_GET(self):
        logline(f"GET {self.path}")
        p = self.path.split("?")[0]
        parts = [x for x in p.split("/") if x != ""]

        # service discovery
        if p == "/.well-known/terraform.json":
            return self._send(200, json.dumps({"providers.v1": "/v1/providers/"}))

        # /dist/<file>
        if len(parts) == 2 and parts[0] == "dist":
            fp = os.path.join(DIST, parts[1])
            if not os.path.isfile(fp):
                return self._send(404, "not found", "text/plain")
            with open(fp, "rb") as f:
                data = f.read()
            return self._send(200, data, "application/octet-stream")

        # /v1/providers/<ns>/<type>/versions
        if parts[:2] == ["v1", "providers"] and parts[-1] == "versions" and len(parts) == 5:
            st = load_state()
            versions = [{"version": v, "protocols": ["5.0"],
                         "platforms": [{"os": "linux", "arch": "amd64"}]}
                        for v in sorted(st["versions"].keys())]
            return self._send(200, json.dumps({"versions": versions}))

        # /v1/providers/<ns>/<type>/<ver>/download/<os>/<arch>
        if parts[:2] == ["v1", "providers"] and len(parts) == 8 and parts[5] == "download":
            ns, typ, ver, _, os_, arch = parts[2], parts[3], parts[4], parts[5], parts[6], parts[7]
            st = load_state()
            if ver not in st["versions"]:
                return self._send(404, "no such version", "text/plain")
            entry = st["versions"][ver]
            key = entry["key"]                      # "X" or "Y"
            keyid = open(os.path.join(DIST, f"{key}.keyid")).read().strip()
            ascii_armor = open(os.path.join(DIST, f"{key}.pub.asc")).read()
            zipname = f"terraform-provider-{typ}_{ver}_{os_}_{arch}.zip"
            shasum = open(os.path.join(DIST, f"{zipname}.sha256")).read().split()[0]
            resp = {
                "protocols": ["5.0"],
                "os": os_, "arch": arch,
                "filename": zipname,
                "download_url": f"https://{HOST}/dist/{zipname}",
                "shasums_url": f"https://{HOST}/dist/SHA256SUMS_{ver}",
                "shasums_signature_url": f"https://{HOST}/dist/SHA256SUMS_{ver}.sig",
                "shasum": shasum,
                "signing_keys": {
                    "gpg_public_keys": [
                        {"key_id": keyid, "ascii_armor": ascii_armor,
                         "trust_signature": "", "source": "nak-corp", "source_url": None}
                    ]
                },
            }
            logline(f"  -> served version {ver} signed by key {key} (key_id {keyid})")
            return self._send(200, json.dumps(resp))

        return self._send(404, "not found", "text/plain")


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.expanduser("/home/nak/tofu-poc/ca/server.pem"),
                        os.path.expanduser("/home/nak/tofu-poc/ca/server.key"))
    srv = ThreadingHTTPServer(("127.0.0.1", 443), H)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    logline("registry server started on 127.0.0.1:443")
    print("registry up on https://registry.nak.local (127.0.0.1:443)")
    srv.serve_forever()


if __name__ == "__main__":
    main()
