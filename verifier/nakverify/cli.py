"""Command line. Exit 0 = ACCEPT, 1 = REJECT, 2 = usage error, unreadable file, or invalid policy (SPEC Section 8).

  python3 -m nakverify bundle --policy POLICY.json --trusted-root TRUSTED_ROOT.json
                              (--artifact FILE | --no-artifact-binding) BUNDLE [--handoff STMT SIG CERT CA]
  python3 -m nakverify lab    --policy POLICY.json --ca CA.pem --artifact FILE --sig SIG CERT.pem
                              [--handoff STMT SIG CERT CA]
  python3 -m nakverify crypto --trusted-root TRUSTED_ROOT.json BUNDLE     (full Sigstore check, no identity policy)
"""
import argparse
import json
import sys

from .policy import Policy, PolicyError

EXIT_ACCEPT, EXIT_REJECT, EXIT_ERROR = 0, 1, 2


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        print(json.dumps({"verdict": "ERROR", "reason": f"usage: {message}"}))
        sys.exit(EXIT_ERROR)


def _load_handoff(args):
    if not args.handoff:
        return None
    from cryptography import x509
    from .handoff import Handoff
    stmt, sig, cert, ca = args.handoff
    return Handoff(open(stmt, "rb").read(), open(sig, "rb").read(),
                   x509.load_pem_x509_certificate(open(cert, "rb").read()),
                   tuple(x509.load_pem_x509_certificates(open(ca, "rb").read())))


def _emit(decision, per, quiet):
    if not quiet:
        print(json.dumps({"verdict": decision.verdict, "code": decision.code, "detail": decision.detail,
                          "observed_owner_id": decision.owner_id,
                          "per_item": [{"verdict": d.verdict, "code": d.code, "observed_owner_id": d.owner_id}
                                       for d in per]}, indent=1))
    return EXIT_ACCEPT if decision.accepted else EXIT_REJECT


def main(argv=None):
    p = _Parser(prog="nakverify", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="mode", required=True)
    b = sub.add_parser("bundle")
    b.add_argument("--policy", required=True)
    b.add_argument("--trusted-root", required=True)
    g = b.add_mutually_exclusive_group(required=True)
    g.add_argument("--artifact")
    g.add_argument("--no-artifact-binding", action="store_true")
    b.add_argument("--handoff", nargs=4, metavar=("STMT", "SIG", "CERT", "CA"))
    b.add_argument("--quiet", action="store_true")
    b.add_argument("bundle")
    lab = sub.add_parser("lab")
    lab.add_argument("--policy", required=True)
    lab.add_argument("--ca", required=True)
    lab.add_argument("--artifact", required=True)
    lab.add_argument("--sig", required=True)
    lab.add_argument("--handoff", nargs=4, metavar=("STMT", "SIG", "CERT", "CA"))
    lab.add_argument("--quiet", action="store_true")
    lab.add_argument("cert")
    c = sub.add_parser("crypto")
    c.add_argument("--trusted-root", required=True)
    c.add_argument("bundle")
    a = p.parse_args(argv)
    try:
        if a.mode == "crypto":
            from .backends import load_bundle_docs
            from .sigstore_check import crypto_only
            res = crypto_only(load_bundle_docs(open(a.bundle, "rb").read()), a.trusted_root)
            print(json.dumps(res, indent=1))
            return EXIT_ACCEPT if res and all(r["crypto"] == "PASS" for r in res) else EXIT_REJECT
        policy = Policy.from_json(open(a.policy, "rb").read())
        ho = _load_handoff(a)
        if a.mode == "bundle":
            from .backends import verify_bundles
            art = None if a.no_artifact_binding else open(a.artifact, "rb").read()
            d, per = verify_bundles(open(a.bundle, "rb").read(), policy, a.trusted_root, art, ho)
            return _emit(d, per, a.quiet)
        from cryptography import x509
        from .backends import verify_lab
        cert = x509.load_pem_x509_certificate(open(a.cert, "rb").read())
        anchors = x509.load_pem_x509_certificates(open(a.ca, "rb").read())
        d, per = verify_lab([(cert, open(a.artifact, "rb").read(), open(a.sig, "rb").read())], policy, anchors, ho)
        return _emit(d, per, a.quiet)
    except (PolicyError, OSError, ValueError) as e:
        print(json.dumps({"verdict": "ERROR", "reason": f"{type(e).__name__}: {e}"}))
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
