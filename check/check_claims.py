#!/usr/bin/env python3
"""Re-derive every number the paper prints from the shipped artifact, and report PASS/FAIL per sentence.

    python3 check/check_claims.py [--root path/to/artifact] [--json OUT]

Stdlib only (Python 3.10+). No network. Reads only files under --root (and, with --originals, the author's
unredacted experiment directories, (not included) to resolve values the text records replace by labels).

Stages
  1. Seals: every records/<RUN>/SHA256SUMS is re-hashed; every row of records/<RUN>/SANITIZATION.tsv is
     checked (verbatim rows must hash to the value in ORIGINAL-SHA256SUMS; redacted rows must differ;
     withheld rows must be absent). records/unsealed/* have no seal by design and are reported UNSEALED.
  2. Claims: each entry of check/claims.json specifies a derivation; the derived values are compared with
     the printed ones under the entry's rule. One line per paper sentence:
        STATUS  id  section  printed  derived  source
  3. Coverage (author only, --paper with a Markdown version of the paper, not included): every numeric
     token in the paper must lie inside the sentence of a claim that prints it, or match a justified exemption
     (EXEMPTIONS below); the rest is reported UNCOVERED, and a claim sentence absent from the paper NOT-FOUND.
     --originals (author only) resolves the values the text records replace by labels from the unredacted records.

Statuses: PASS, FAIL, WITHHELD (value derivable only from material the release does not include; none in v1.0), UNSEALED (record never sealed, by design), NOT-DERIVABLE (no shipped file
yields the value; the reason says which aggregate is missing), INFO (informational, never affects the exit code).

Exit status: 0 only if there is no FAIL, NOT-DERIVABLE or seal FAIL (and, with --paper, no UNCOVERED token and no
NOT-FOUND sentence).
"""
import argparse, ast, base64, csv, glob, hashlib, json, os, re, statistics, sys
from decimal import Decimal, ROUND_HALF_UP

HERE = os.path.dirname(os.path.abspath(__file__))

# Location of each record in the author's unredacted copy: read from an origins.json file inside the --originals
# root (not included). Used only with --originals.
ORIGINS = {}


def _load_origins(root):
    p = os.path.join(root, "evidence", "2026-11-28", "anon-commitments", "origins.json")
    if os.path.exists(p):
        ORIGINS.update(json.load(open(p)))


SAN_HEADER = ["path", "status", "reason", "original_sha256", "shipped_sha256"]
WORDS = {"none": 0, "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
         "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "ninety": 90}


class Withheld(Exception):
    """The value exists in the release only as a label."""


class NotDerivable(Exception):
    """No shipped file yields the value."""


# ----------------------------------------------------------------------------------------------- context
class Ctx:
    def __init__(self, root, originals=None, paper=None):
        self.root, self.originals, self.paper = root, originals, paper
        self.missing = set()          # shipped paths a claim needed but did not find
        self.problems = []            # relation failures found while deriving the current claim
        self.notes = []
        self.sources = []
        self._json = {}

    # -- path resolution
    def census(self, name):
        p = os.path.join(self.root, "census", "data", name)
        if os.path.exists(p):
            return p
        self.missing.add("census/data/" + name)
        raise NotDerivable("missing shipped file census/data/" + name)

    def rec_dirs(self, run):
        """Directories to read a record from: the unredacted original (with --originals), else the release."""
        if self.originals and run in ORIGINS:
            ds = [os.path.join(self.originals, d) for d in ORIGINS[run]]
            ds = [d for d in ds if os.path.isdir(d)]
            if ds:
                return ds
        d = os.path.join(self.root, "records", run)
        return [d] if os.path.isdir(d) else []

    def rec(self, run, pattern, all_=False, optional=False):
        hits = []
        for d in self.rec_dirs(run):
            hits += sorted(glob.glob(os.path.join(d, pattern)))
        if not hits:
            if optional:
                return [] if all_ else None
            self.missing.add("records/%s/%s" % (run, pattern))
            raise NotDerivable("missing shipped file records/%s/%s" % (run, pattern))
        return hits if all_ else hits[0]

    def path(self, rel):
        """A release-relative path used in a claims.json variable."""
        parts = rel.split("/")
        if parts[0] == "census":
            return self.census("/".join(parts[2:]))
        if parts[0] == "records":
            run = parts[1] if parts[1] != "unsealed" else "unsealed/" + parts[2]
            rest = "/".join(parts[2:] if parts[1] != "unsealed" else parts[3:])
            return self.rec(run, rest)
        p = os.path.join(self.root, rel)
        if not os.path.exists(p):
            self.missing.add(rel)
            raise NotDerivable("missing shipped file " + rel)
        return p

    def json(self, rel_or_abs):
        p = rel_or_abs if os.path.isabs(rel_or_abs) else self.path(rel_or_abs)
        if p not in self._json:
            with open(p, encoding="utf-8") as fh:
                self._json[p] = json.load(fh)
        return self._json[p]

    def text(self, p):
        with open(p, encoding="utf-8", errors="replace") as fh:
            return fh.read()

    def fail(self, msg):
        self.problems.append(msg)


def jget(obj, keys):
    for k in keys:
        if isinstance(obj, list):
            k = int(k)
        obj = obj[k]
    return obj


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------------------------- generic expressions
def wilson(k, n, z=1.959963984540054):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    den = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5)
    return (100 * (c - r) / den, 100 * (c + r) / den)


FUNCS = {"wilson_lo": lambda k, n: wilson(k, n)[0], "wilson_hi": lambda k, n: wilson(k, n)[1],
         "abs": abs, "min": min, "max": max, "int": int}


CMP = {ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b, ast.Lt: lambda a, b: a < b,
       ast.Gt: lambda a, b: a > b, ast.LtE: lambda a, b: a <= b, ast.GtE: lambda a, b: a >= b}


def safe_eval(expr, env):
    tree = ast.parse(expr, mode="eval")

    def ev(n):
        if isinstance(n, ast.Expression):
            return ev(n.body)
        if isinstance(n, ast.Constant) and isinstance(n.value, (int, float, str)):
            return n.value
        if isinstance(n, ast.Name):
            return env[n.id]
        if isinstance(n, ast.BinOp) and type(n.op) in (ast.Add, ast.Sub, ast.Mult, ast.Div):
            a, b = ev(n.left), ev(n.right)
            return {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b,
                    ast.Div: lambda: a / b}[type(n.op)]()
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            return -ev(n.operand)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in FUNCS:
            return FUNCS[n.func.id](*[ev(a) for a in n.args])
        if isinstance(n, ast.Compare) and len(n.ops) == 1 and type(n.ops[0]) in CMP:
            return CMP[type(n.ops[0])](ev(n.left), ev(n.comparators[0]))
        raise ValueError("disallowed expression element: %s" % ast.dump(n))
    return ev(tree)


def resolve_var(ctx, spec):
    if isinstance(spec, list):
        f, keys = spec[0], spec[1:]
        ctx.sources.append(f)
        try:
            return jget(ctx.json(f), keys)
        except (KeyError, IndexError, TypeError):
            raise NotDerivable("key %s not found in %s" % ("/".join(map(str, keys)), f))
    if "any" in spec:                          # first alternative key path that exists
        for alt in spec["any"]:
            try:
                return resolve_var(ctx, alt)
            except NotDerivable:
                ctx.sources.pop() if ctx.sources and ctx.sources[-1] == alt[0] else None
        raise NotDerivable("none of the key paths %s found" % ["/".join(map(str, a[1:])) for a in spec["any"]])
    if "count" in spec or "sum" in spec:
        lst = resolve_var(ctx, spec.get("count") or spec.get("sum"))
        sel = [x for x in lst if all(x.get(k) == v for k, v in spec.get("where", {}).items())]
        return len(sel) if "count" in spec else sum(x[spec["field"]] for x in sel)
    if "len" in spec:
        return len(resolve_var(ctx, spec["len"]))
    if "keyint" in spec:                       # a definitional threshold encoded in a source key name
        resolve_var(ctx, spec["keyint"])
        m = re.search(spec["re"], str(spec["keyint"][-1]))
        if not m:
            raise NotDerivable("key name %s does not encode a threshold" % spec["keyint"][-1])
        return int(m.group(1))
    if "date" in spec:
        v = str(resolve_var(ctx, spec["date"]))
        m = re.search(r"(\d{4})-(\d{2})-(\d{2})", v)
        if not m:
            raise NotDerivable("no date in %s" % v)
        y, mo, d = m.groups()
        if spec.get("fmt") == "dmy":
            months = ["January", "February", "March", "April", "May", "June", "July", "August",
                      "September", "October", "November", "December"]
            return "%d %s %s" % (int(d), months[int(mo) - 1], y)
        return "%s-%s-%s" % (y, mo, d)
    raise ValueError("bad variable spec %r" % spec)


def d_expr(ctx, claim):
    a = claim["args"]
    env = {k: resolve_var(ctx, v) for k, v in a["vars"].items()}
    for lhs, rhs in a.get("also", []):
        x, y = safe_eval(lhs, env), safe_eval(rhs, env)
        if not (x == y or (isinstance(x, float) or isinstance(y, float)) and abs(x - y) < 1e-9):
            ctx.fail("consistency %s (%r) != %s (%r)" % (lhs, x, rhs, y))
    return [safe_eval(e, env) for e in a["values"]]


# ------------------------------------------------------------------------------- record-specific parsers
def kv_file(p):
    out = {}
    for line in open(p, encoding="utf-8", errors="replace"):
        m = re.match(r"\s*([A-Z_0-9]+)=['\"]?(.*?)['\"]?\s*$", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def last_exit(p):
    lines = [l.strip() for l in open(p, encoding="utf-8", errors="replace") if l.strip()]
    for l in reversed(lines):
        m = re.match(r"exit=(\d+)$", l)
        if m:
            return int(m.group(1))
    return None


def r1_arm(ctx):
    """The default-settings arm of R1: the repository directory present with fields.txt in both phases."""
    befores = ctx.rec("R1", "out/before/*/fields.txt", all_=True)
    for b in befores:
        repo = os.path.basename(os.path.dirname(b))
        a = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(b))), "after", repo, "fields.txt")
        if os.path.exists(a):
            return os.path.dirname(b), os.path.dirname(a)
    raise NotDerivable("records/R1: no repository with fields.txt in both out/before and out/after")


FULCIO_PREFIX = bytes([0x2B, 6, 1, 4, 1, 0x83, 0xBF, 0x30, 1])     # 1.3.6.1.4.1.57264.1


def fulcio_exts(der):
    """Map n -> raw extension value bytes for every OID 1.3.6.1.4.1.57264.1.n in a DER certificate."""
    out, i = {}, 0
    while True:
        j = der.find(b"\x06", i)
        if j < 0 or j + 2 >= len(der):
            return out
        L = der[j + 1]
        oid = der[j + 2:j + 2 + L]
        if L == len(FULCIO_PREFIX) + 1 and oid.startswith(FULCIO_PREFIX):
            k = j + 2 + L
            if der[k] == 0x01:                 # critical flag
                k += 3
            if der[k] == 0x04:
                ln = der[k + 1]
                k += 2
                if ln & 0x80:
                    nb = ln & 0x7F
                    ln = int.from_bytes(der[k:k + nb], "big")
                    k += nb
                out[oid[-1]] = der[k:k + ln]
        i = j + 1


def bundle_exts(p):
    try:
        b = json.loads(open(p, encoding="utf-8").readline())
        vm = b["verificationMaterial"]
        raw = vm.get("certificate", {}).get("rawBytes") or vm["x509CertificateChain"]["certificates"][0]["rawBytes"]
        e = fulcio_exts(base64.b64decode(raw, validate=True))
        return e or None
    except Exception:
        return None


NAME_VALUED = {5: "repository (.1.5)", 8: "issuer (.1.8)", 9: "build signer URI (.1.9)",
               12: "source repository URI (.1.12)", 16: "owner URI (.1.16)", 18: "build config URI (.1.18)"}
ID_FIELDS = {15: ".1.15", 17: ".1.17", 24: ".1.24"}
PER_RUN = {3, 10, 13, 19, 21}          # commit digests (.1.3/.1.10/.1.13/.1.19) and run invocation URI (.1.21)


def d_r1_fields(ctx, claim):
    b, a = r1_arm(ctx)
    fb, fa = kv_file(os.path.join(b, "fields.txt")), kv_file(os.path.join(a, "fields.txt"))
    db = open(os.path.join(b, "san_der_sha256.txt")).read().split()[-1]
    da = open(os.path.join(a, "san_der_sha256.txt")).read().split()[-1]
    ctx.sources += ["records/R1/out/{before,after}/<repo>/fields.txt", "san_der_sha256.txt", "bundle.jsonl"]
    same = fb["SAN"] == fa["SAN"] and fb["ISSUER"] == fa["ISSUER"] and fb["OWNER"] == fa["OWNER"] \
        and fb["REPO"] == fa["REPO"] and db == da
    if not same:
        ctx.fail("a name-valued field (SAN, its DER, issuer, owner, repository) differs between P and S")
    eb, ea = bundle_exts(os.path.join(b, "bundle.jsonl")), bundle_exts(os.path.join(a, "bundle.jsonl"))
    if eb is None or ea is None:
        # certificates withheld: compare what fields.txt and the *.withheld.json stubs contain (labels; equal
        # labels mean equal values)
        n = sum(fb[k] != fa[k] for k in ("OWNER_ID", "REPO_ID"))
        sb, sa = (os.path.join(x, "bundle.jsonl.withheld.json") for x in (b, a))
        if os.path.exists(sb) and os.path.exists(sa):
            ctx.sources.append("records/R1/out/{before,after}/<repo>/bundle.jsonl.withheld.json")
            cb, ca = (json.load(open(x))["bundles"][0]["leaf_certificate"] for x in (sb, sa))
            for k in ("san", "san_der_sha256", "oidc_issuer_1_8", "fulcio_extensions_present"):
                if cb.get(k) != ca.get(k):
                    ctx.fail("stub field %s differs between P and S" % k)
            for k in ("source_repository_owner_id_1_17", "source_repository_id_1_15"):
                if cb.get(k) == ca.get(k):
                    ctx.fail("stub field %s is equal for P and S" % k)
        if ctx.problems:
            return ["differs", n]
        raise Withheld("certificates withheld; name-valued fields equal and %d of the 2 comparable ids (.1.15, .1.17) differ in "
                       "fields.txt and the stubs; the third, .1.24, needs the certificate (--originals)" % n)
    for n, label in NAME_VALUED.items():
        if eb.get(n) != ea.get(n):
            ctx.fail("name-valued extension %s differs" % label)
            same = False
    differing_ids = sum(1 for n in ID_FIELDS if eb.get(n) is not None and eb.get(n) != ea.get(n))
    other = sorted(n for n in set(eb) | set(ea) if eb.get(n) != ea.get(n) and n not in ID_FIELDS and n not in PER_RUN)
    if other:
        ctx.fail("unexpected differing extensions: " + ", ".join(".1.%d" % n for n in other))
    ctx.notes.append("ids differing: %s; per-run/commit fields differing: %s" % (
        ",".join(v for n, v in ID_FIELDS.items() if eb.get(n) != ea.get(n)),
        ",".join(".1.%d" % n for n in sorted(PER_RUN) if eb.get(n) != ea.get(n))))
    return ["byte-identical" if same else "differs", differing_ids]


def d_r1_delivery(ctx, claim):
    b, a = r1_arm(ctx)
    hb = open(os.path.join(b, "fetched_sha256.txt")).read().split()[-1]
    ha = open(os.path.join(a, "fetched_sha256.txt")).read().split()[-1]
    n1 = os.path.join(a, "N1-gh-repo.txt")
    ctx.sources += ["records/R1/out/{before,after}/<repo>/fetched_sha256.txt", "records/R1/out/after/<repo>/N1-gh-repo.txt"]
    if last_exit(os.path.join(b, "N1-gh-repo.txt")) != 0:
        ctx.fail("the consumer did not accept P's asset before the rename")
    if last_exit(os.path.join(b, "fetch.txt")) != 0 or last_exit(os.path.join(a, "fetch.txt")) != 0:
        ctx.fail("a download did not succeed")
    # the consumer recorded stdout+stderr together: anything other than the command echo, the JSON result
    # and the exit line is error/warning output
    extra = [l for l in open(n1, encoding="utf-8", errors="replace")
             if l.strip() and not l.startswith("$ ") and not l.lstrip().startswith(("[", "{")) and not re.match(r"exit=\d+", l.strip())]
    return ["different" if hb != ha else "same", last_exit(n1), "empty" if not extra else "%d lines" % len(extra)]


def d_r1_gh_owner(ctx, claim):
    b, a = r1_arm(ctx)
    s = kv_file(os.path.join(a, "fields.txt"))["OWNER_ID"]
    p = kv_file(os.path.join(b, "fields.txt"))["OWNER_ID"]
    t = open(os.path.join(a, "N1-gh-repo.txt"), encoding="utf-8", errors="replace").read()
    ids = set(re.findall(r'"sourceRepositoryOwnerIdentifier"\s*:\s*"([^"]+)"', t))
    ctx.sources += ["records/R1/out/after/<repo>/N1-gh-repo.txt", "fields.txt"]
    if last_exit(os.path.join(a, "N1-gh-repo.txt")) != 0:
        ctx.fail("gh did not accept")
    got = "S's owner identifier" if ids == {s} and s != p else "ids in output: %d" % len(ids)
    rej = []
    for n in ("I1-nak-verify", "I2-sigstore-python", "I3-sigstore-go"):
        f = os.path.join(a, n + ".txt")
        if os.path.exists(f):
            ok_before = last_exit(os.path.join(b, n + ".txt")) == 0
            rej.append(last_exit(f) not in (0, None) and ok_before)
    if not rej:
        raise NotDerivable("records/R1: no owner-id-pinned consumer output")
    return [got, "rejected" if all(rej) else "not all rejected"]


def d_r1_http422(ctx, claim):
    hits = []
    dirs = [os.path.join(d, "out") for d in ctx.rec_dirs("R1")] + ctx.rec_dirs("R1-publish-log")
    for d in dirs:
        for p in glob.glob(os.path.join(d, "**", "*"), recursive=True):
            if os.path.isfile(p) and not p.endswith((".md", "SHA256SUMS", ".tsv")):
                t = open(p, encoding="utf-8", errors="replace").read()
                m = re.search(r"HTTP (\d{3})[^\n]*", t)
                if m and "used by an immutable release" in t:
                    hits.append((int(m.group(1)), p))
    if hits:
        ctx.sources.append("records/R1-publish-log/ (raw log)" if "R1-publish-log" in hits[0][1] else "records/R1/out/")
        if not re.search(r"(?m)^.*exit code [1-9]", open(hits[0][1], encoding="utf-8", errors="replace").read()):
            ctx.notes.append("no non-zero exit line found next to the refusal")
        return [hits[0][0]]
    ctx.missing.add("records/R1-publish-log/<raw successor publish log>")
    raise NotDerivable("no raw output records the HTTP 422 refusal; only the R1 RESULTS.md prose states it "
                       "(needs the successor's raw publish log)")


def r2_lines(ctx, run="R2"):
    p = ctx.rec(run, "run.log" if run == "R2" else "r2lin-run.log")
    return open(p, encoding="utf-8", errors="replace").read()


def r2_versions(t):
    v = {}
    pats = {"gh": r"gh version (\S+)", "cosign": r"GitVersion:\s+(v\d\S*)", "slsa-verifier": r"GitVersion:\s+(\d\S*)",
            "sigstore-python": r"sigstore-python (\S+)", "@sigstore/verify": r"@sigstore/verify (\S+)",
            "sigstore-go": r"sigstore/sigstore-go (v?\S+)"}
    for k, pat in pats.items():
        m = re.search(pat, t)
        if m:
            v[k] = m.group(1)
    return v


def r2_verdicts(t):
    out = {}
    for m in re.finditer(r"^(\S+)\.(gh|cosign|slsa-verifier|nak-verify|sigstore-python|sigstore-go|sigstore-js)\.(\S+)[ \t]+exit=(\d+)[ \t]*(.*)$", t, re.M):
        out[(m.group(1), m.group(2), m.group(3))] = (int(m.group(4)), m.group(5).strip())
    return out


NAME_PINS = {"gh": ["owner", "repo"], "cosign": ["identity", "identity-regexp-owner"], "sigstore-python": ["name"],
             "sigstore-go": ["name"], "sigstore-js": ["name"]}
ID_PINS = {"sigstore-python": "name+pred-id", "sigstore-go": "name+pred-id", "sigstore-js": "name+pred-id-der",
           "nak-verify": "pred-id"}


def stock_accepts(ctx, case="e3-S"):
    t = r2_lines(ctx)
    ctx.sources.append("records/R2/run.log")
    vd = r2_verdicts(t)
    acc = [tool for tool, modes in NAME_PINS.items() if all(vd.get((case, tool, m), (1,))[0] == 0 for m in modes)]
    rejecting = [tool for tool, m in ID_PINS.items() if vd.get((case, tool, m), (0,))[0] != 0]
    if set(rejecting) != set(ID_PINS):
        ctx.fail("id pins not all rejecting %s: %s" % (case, rejecting))
    return acc, vd, t


def controllers_admit(ctx):
    pc = ctx.rec("unsealed/kind-demo", "evidence/pc_admit_B_result.txt")
    ky = ctx.rec("unsealed/kind-demo", "evidence/ky_admit_B_result.txt")
    ctx.sources.append("records/unsealed/kind-demo/evidence/{pc,ky}_admit_B_result.txt")
    return sum(1 for p in (pc, ky) if re.search(r"^pod/\S+ created", open(p).read(), re.M))


def d_stack_accepts(ctx, claim):
    acc, _, _ = stock_accepts(ctx)
    return [len(acc), controllers_admit(ctx)]


def d_r2_tools(ctx, claim):
    acc, vd, t = stock_accepts(ctx)
    v = r2_versions(t)
    want = claim["args"]["tools"]
    if any(k not in v for k in want):
        raise NotDerivable("records/R2/run.log lacks a version line for " + ",".join(k for k in want if k not in v))
    vals = [v[k] for k in want]
    if claim["args"].get("count_accepts"):
        vals = [len(acc)] + vals
    # R2-linux corroborates the CLI versions on a second host
    try:
        tl = r2_versions(r2_lines(ctx, "R2-linux"))
        ctx.sources.append("records/R2-linux/r2lin-run.log")
        for k in tl:
            if k in v and tl[k] != v[k]:
                ctx.fail("R2-linux %s version %s != R2 %s" % (k, tl[k], v[k]))
    except NotDerivable:
        ctx.notes.append("R2-linux not shipped; versions from R2 only")
    return vals


def d_r2_slsa(ctx, claim):
    t = r2_lines(ctx)
    ctx.sources.append("records/R2/run.log")
    v = r2_versions(t)
    # "e3-P.slsa-verifier  exit=1 ..." lines have no mode component; parse them directly
    plain = re.findall(r"^(e3-[PS])\.slsa-verifier\s+exit=(\d+)", t, re.M)
    if not plain or any(int(x) == 0 for _, x in plain) or {c for c, _ in plain} != {"e3-P", "e3-S"}:
        ctx.fail("slsa-verifier did not fail on both P and S")
    return [v.get("slsa-verifier", "?")]


def d_table5(ctx, claim):
    acc, vd, t = stock_accepts(ctx)
    v = r2_versions(t)
    env = open(ctx.rec("unsealed/kind-demo", "evidence/ENV.txt")).read()
    pc = re.search(r"app (v\d[\w.]*)", env)
    ky = re.search(r"kyverno:(v?\d[\w.]*)", env)
    ctx.sources += ["records/R2/run.log", "records/unsealed/kind-demo/evidence/ENV.txt", "records/R1/out/after/<repo>/*.txt"]
    for tool in ("cosign", "gh", "sigstore-go", "sigstore-python", "sigstore-js"):
        if tool not in acc:
            ctx.fail("%s does not accept S under the name pin in R2" % tool)
    # R1 rows of the table: N1-N4 accept S, I2/I3 reject S
    b, a = r1_arm(ctx)
    for n in ("N1-gh-repo", "N2-gh-owner", "N3-cosign-identity", "N4-cosign-owner-regexp"):
        if last_exit(os.path.join(a, n + ".txt")) != 0:
            ctx.fail("R1 %s does not accept S" % n)
    for n in ("I2-sigstore-python", "I3-sigstore-go", "I1-nak-verify"):
        if last_exit(os.path.join(a, n + ".txt")) in (0, None):
            ctx.fail("R1 %s does not reject S" % n)
    if controllers_admit(ctx) != 2:
        ctx.fail("kind demo: not both controllers admitted the successor-signed image")
    return [v.get("cosign"), v.get("gh"), v.get("sigstore-go"), v.get("sigstore-python"), v.get("@sigstore/verify"),
            pc.group(1) if pc else None, ky.group(1) if ky else None, v.get("slsa-verifier")]


def d_kind_demo(ctx, claim):
    env = open(ctx.rec("unsealed/kind-demo", "evidence/ENV.txt")).read()
    ctx.sources.append("records/unsealed/kind-demo/evidence/ENV.txt")
    pc = re.search(r"app (v\d[\w.]*)", env)
    ky = re.search(r"kyverno:(v?\d[\w.]*)", env)
    n = controllers_admit(ctx)
    return [pc.group(1) if pc else None, ky.group(1) if ky else None, "both admitted" if n == 2 else "%d admitted" % n]


def d_r3_kyverno(ctx, claim):
    log = open(ctx.rec("R3", "incluster/r3-final.log"), encoding="utf-8", errors="replace").read()
    ctx.sources.append("records/R3/incluster/r3-final.log")
    m = re.search(r"kyverno:(v?\d[\w.]*)", log)
    return [m.group(1) if m else None]


def d_r3_pins(ctx, claim):
    out = {}
    for n in ("O1_apply_ownerid", "O2_podS_ownerid", "O3_podP_ownerid", "D1_pin_1_5_repo_P", "D2_pin_1_17_owner_P", "D3_pin_1_6_ref_P"):
        out[n] = open(ctx.rec("R3", "incluster/out/%s.txt" % n), encoding="utf-8", errors="replace").read()
    ctx.sources.append("records/R3/incluster/out/{O1,O2,O3,D1,D2,D3}*.txt")
    if "created" not in out["O1_apply_ownerid"]:
        ctx.fail("the .1.17 policy was not applied without error")
    mode = claim["args"]["mode"]
    if mode == "listing1":
        msgs = [re.search(r"invalid certificate extension (\S+?)'?\s*$", out[k], re.M) for k in ("O3_podP_ownerid", "O2_podS_ownerid")]
        if not all(msgs) or msgs[0].group(1) != msgs[1].group(1):
            ctx.fail("P and S denials do not contain the same invalid-extension message")
        return [msgs[0].group(1) if msgs[0] else None]
    if mode != "pins":
        raise ValueError("unknown mode %r" % mode)
    adm = all(re.search(r"^pod/\S+ created", out[k], re.M) for k in ("D1_pin_1_5_repo_P", "D3_pin_1_6_ref_P"))
    return ["admitted" if adm else "denied"]


def d_bench_overhead(ctx, claim):
    """Section 8.4: hand-off size from the sealed R3b material, median times of
    the released reference verifier from verifier/bench/results.json (median over trials of per-trial medians)."""
    p = os.path.join(ctx.root, "verifier", "bench", "results.json")
    if not os.path.exists(p):
        raise NotDerivable("verifier/bench/results.json missing")
    b = json.load(open(p))
    ctx.sources += ["verifier/bench/results.json", "verifier/tests/fixtures/r3b/handoff-P-to-1002.*"]
    fx = os.path.join(ctx.root, "verifier", "tests", "fixtures", "r3b")
    size = sum(os.path.getsize(os.path.join(fx, "handoff-P-to-1002." + k)) for k in ("json", "sig", "cert.pem"))
    if size != b["handoff_size_bytes"]:
        ctx.fail("fixture hand-off size %d != results.json %d" % (size, b["handoff_size_bytes"]))
    meds = [t["no_handoff"]["median_us"] for t in b["per_trial"]], [t["with_handoff"]["median_us"] for t in b["per_trial"]]
    if statistics.median(meds[0]) != b["median_us_no_handoff"] or statistics.median(meds[1]) != b["median_us_with_handoff"]:
        ctx.fail("reported medians are not the median of the per-trial medians")
    if len(b["per_trial"]) != b["trials"]:
        ctx.fail("trial count mismatch")
    ctx.notes.append("median_us %s -> %s; sealed R3b prototype on the same host: %s" % (
        b["median_us_no_handoff"], b["median_us_with_handoff"], b.get("r3b_original_verifier_on_this_host")))
    return [size, Decimal(str(b["median_us_no_handoff"])) / 1000, Decimal(str(b["median_us_with_handoff"])) / 1000,
            b["n"], b["trials"]]


def d_r3b_listing2(ctx, claim):
    files = ctx.rec("R3b", "lab/out/handoff-P-to-*.json", all_=True)
    ctx.sources += ["records/R3b/lab/out/handoff-P-to-*.json", "records/R3b/lab/out/claims-{P,S}.json"]
    stmts = [json.load(open(f)) for f in files]
    cp = json.load(open(ctx.rec("R3b", "lab/out/claims-P.json")))
    cs = json.load(open(ctx.rec("R3b", "lab/out/claims-S.json")))
    good = [s for s in stmts if s.get("to_owner_id") == cs.get("repository_owner_id")]
    if not good:
        ctx.fail("no hand-off statement gives S's owner id as its successor")
        return [None, None]
    s = good[0]
    if s.get("type") != "owner-handover/v1" or s.get("from_owner_id") != cp.get("repository_owner_id"):
        ctx.fail("hand-off statement type or from_owner_id does not match P")
    return [s["from_owner_id"], s["to_owner_id"]]


def d_r3b_cases(ctx, claim):
    log = open(ctx.rec("R3b", "lab/run.log"), encoding="utf-8", errors="replace").read()
    ctx.sources.append("records/R3b/lab/run.log")
    res = re.findall(r"^(ACCEPT|REJECT) (.*)$", log, re.M)
    txt = "\n".join("%s %s" % r for r in res)
    named = bool(re.search(r"^ACCEPT owner id \S+ admitted by hand-off", txt, re.M))
    self_signed = bool(re.search(r"^REJECT hand-off signed by owner id", txt, re.M))
    other = bool(re.search(r"^REJECT hand-off statement does not name", txt, re.M))
    return ["admitted" if named else "not admitted", "rejected" if self_signed else "not rejected",
            "rejected" if other else "not rejected"]


def d_r3b_rules(ctx, claim):
    log = open(ctx.rec("R3b", "rules/run.log"), encoding="utf-8", errors="replace").read()
    ctx.sources.append("records/R3b/rules/run.log")
    blocks = re.split(r"\n(?=== )", log)
    forg = [b for b in blocks if re.search(r"P0 reject any owner-id change\s+REJECT", b)]
    if len(forg) < 2:
        raise NotDerivable("records/R3b/rules/run.log: expected two forgery cases")
    p2p3 = all(all(v == "ACCEPT" for v in re.findall(r"^P[23] .*?\s(ACCEPT|REJECT)\s*$", b, re.M)) for b in forg)
    p0p1 = all(all(v == "REJECT" for v in re.findall(r"^P[01] .*?\s(ACCEPT|REJECT)\s*$", b, re.M)) for b in forg)
    return ["admit" if p2p3 else "not all admit", "reject" if p0p1 else "not all reject"]


def d_nak_verify_e3(ctx, claim):
    _, vd, _ = stock_accepts(ctx)
    p, s = vd.get(("e3-P", "nak-verify", "pred-id")), vd.get(("e3-S", "nak-verify", "pred-id"))
    if not p or not s:
        raise NotDerivable("records/R2/run.log lacks nak-verify lines")
    return ["accepted" if p[0] == 0 else "rejected", "rejected" if s[0] != 0 else "accepted"]


def d_r5(ctx, claim):
    log = open(ctx.rec("R5", "r5b-run.log"), encoding="utf-8", errors="replace").read()
    ex = open(ctx.rec("R5", "out/EXITS-canonical.txt"), encoding="utf-8", errors="replace").read()
    ctx.sources += ["records/R5/r5b-run.log", "records/R5/out/EXITS-canonical.txt"]
    m = re.search(r"OpenTofu (v?\d[\w.]*)", log)
    ph = dict(re.findall(r"^(phase\d) [^:]+:\s+(.*)$", ex, re.M))
    key = lambda s: (re.search(r"key ID (\S+)", s) or [None, None])[1]
    ext = lambda s: (re.search(r"\(exit (\d+)\)", s) or [None, None])[1]
    if not (ext(ph.get("phase2", "")) == "0" and key(ph.get("phase2", "")) != key(ph.get("phase1", ""))):
        ctx.fail("phase 2 did not install a version signed by a different key with exit 0")
    if ext(ph.get("phase3", "")) != "0":
        ctx.fail("phase 3 (same content, substituted key) was not accepted")
    if ext(ph.get("phase4", "")) == "0":
        ctx.fail("phase 4 (changed content) was not blocked by the lock file")
    return [m.group(1) if m else None]


def d_rename_ratio(ctx, claim):
    """Section 8.3: renames versus identifier changes over the same names (exact-case), from the census-metrics log."""
    t = open(ctx.rec("census-metrics", "timeline_metrics.log"), encoding="utf-8", errors="replace").read()
    ctx.sources.append("records/census-metrics/timeline_metrics.log")
    m1 = re.search(r"\[exact-case\] names signed by >=2 owner ids=\d+ .*owner-id changes \(sum k-1\)=(\d+)", t)
    m2 = re.search(r"\[exact-case\] owner ids seen under >=2 names=\d+ rename transitions \(sum k-1\)=(\d+)", t)
    m3 = re.search(r"\[exact-case\] per 1,000 names .* ratio=([\d.]+)", t)
    if not (m1 and m2 and m3):
        raise NotDerivable("timeline_metrics.log: exact-case lines not found")
    changes, renames, ratio = int(m1.group(1)), int(m2.group(1)), float(m3.group(1))
    if abs(renames / changes - ratio) > 0.01:
        ctx.fail("logged ratio %.2f != %d / %d" % (ratio, renames, changes))
    fr = json.load(open(os.path.join(ctx.root, "census", "data", "false_reject_cost.summary.json")))
    if fr["q1_population_at_risk"]["realized_handovers"] != changes:
        ctx.fail("identifier changes differ from false_reject_cost q1 realized_handovers")
    ctx.notes.append("exact-case: %d renames / %d identifier changes = %.2f" % (renames, changes, ratio))
    return [renames, changes]


def d_timeline_metrics(ctx, claim):
    t = open(ctx.rec("census-metrics", "timeline_metrics.log"), encoding="utf-8", errors="replace").read()
    ctx.sources.append("records/census-metrics/timeline_metrics.log")
    fold = re.search(r"\[case-folded\] names signed by >=2 owner ids=(\d+)", t)
    exact = re.search(r"\[exact-case\] names signed by >=2 owner ids=(\d+).*?owner-id changes \(sum k-1\)=(\d+)", t)
    if not fold or not exact:
        raise NotDerivable("timeline_metrics.log lacks the names-under-two-ids lines")
    vals = {"fold": int(fold.group(1)), "exact": int(exact.group(1)), "changes": int(exact.group(2))}
    return [vals[k] for k in claim["args"]["fields"]]


def d_handover91(ctx, claim):
    h = ctx.json("census/data/handover_91_review.json")
    tk = ctx.json("census/data/takeover_summary.json")
    ctx.sources += ["census/data/handover_91_review.json", "census/data/takeover_summary.json",
                    "records/census-metrics/timeline_metrics.log"]
    cases = h["cases"]
    lab = lambda k: sum(1 for c in cases if c["label"] == k)
    if len(cases) != tk["n_handovers"]:
        ctx.fail("case count != takeover_summary n_handovers")
    owners = len({c["owner"] for c in cases})
    if owners != tk["n_owners_with_multiple_selfsigned_ids"]:
        ctx.fail("distinct owners in the 91 cases (%d) != takeover_summary (%d)" % (owners, tk["n_owners_with_multiple_selfsigned_ids"]))
    try:
        ex = d_timeline_metrics(ctx, {"args": {"fields": ["exact", "changes"]}})
        if ex != [owners, len(cases)]:
            ctx.fail("timeline_metrics exact-case %s != review %s" % (ex, [owners, len(cases)]))
    except NotDerivable:
        ctx.notes.append("census-metrics record not shipped")
    vals = {"n": len(cases), "owners": owners, "same": lab("SAME_ENTITY"), "indet": lab("INDETERMINATE"),
            "diff": lab("DIFFERENT_PARTY")}
    return [vals[k] for k in claim["args"]["fields"]]


# ---- counts computed from withheld per-identity inputs, shipped as one counts-only aggregate
GC = "census/data/withheld_input_counts_2026-11-28.json"


def d_r9_exact(ctx, claim):
    g = ctx.json(GC)["section5_3_exact_san"]
    ci = ctx.json(ctx.rec("R9", "r9-aggregate.json"))
    ctx.sources += [GC, "records/R9/r9-aggregate.json"]
    c = g["case_insensitive_owner_match"]
    if (c["owners"], c["distinct_exact_sans"], c["distinct_repositories"]) != \
            (ci["matched_in_r9"], ci["distinct_exact_sans_total"], ci["distinct_repositories_total"]):
        ctx.fail("withheld_input_counts' case-insensitive block does not reproduce the sealed R9 aggregate")
    e = g["exact_case_owner_match"]
    if e["owners"] != ctx.json("census/data/freed_partition_2026-08-03.json")["classes"]["REGISTRABLE"]["n"]:
        ctx.fail("exact-case matched owners != REGISTRABLE count")
    vals = {"owners": e["owners"], "sans": e["distinct_exact_sans"], "repos": e["distinct_repositories"],
            "median": e["sans_per_owner_median"], "one": e["owners_with_one_san"]}
    return [vals[k] for k in claim["args"]["fields"]]


# ---- Appendix C / Table 6
VERDICTS = ["exposed", "first-use", "non-default", "defended", "undetermined", "outside-other", "outside-nobinding"]


def norm_verdict(v):
    v = v.strip().lower()
    if v.startswith("outside"):
        return "outside-nobinding" if "binding" in v else "outside-other"
    for key, out in (("first", "first-use"), ("non-default", "non-default"), ("nondefault", "non-default"),
                     ("undetermined", "undetermined"), ("defended", "defended"), ("exposed", "exposed")):
        if key in v:
            return out
    return "?" + v


def paper_appc_rows(text):
    m = re.search(r"APPENDIX-C:BEGIN(.*?)APPENDIX-C:END", text, re.S)
    if not m:
        return None
    rows = {}
    for line in m.group(1).splitlines():
        mm = re.match(r"\|\s*([A-Z]\d{2})\s*\|(.*)\|\s*$", line)
        if mm:
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", mm.group(2))]
            rows[mm.group(1)] = norm_verdict(cells[1])
    return rows


def appc(ctx):
    p = os.path.join(ctx.root, "classification", "systems.csv")
    paper_rows = paper_appc_rows(ctx.paper) if ctx.paper else None
    if os.path.exists(p):
        rows = {}
        with open(p, encoding="utf-8", newline="") as fh:
            for r in csv.DictReader(fh):
                rows[r["id"].strip()] = norm_verdict(r["verdict"])
        ctx.sources.append("classification/systems.csv")
        if paper_rows is not None:
            if set(rows) != set(paper_rows):
                ctx.fail("ids differ between classification CSV and the paper's Appendix C: %s" %
                         sorted(set(rows) ^ set(paper_rows))[:10])
            diff = [k for k in rows if k in paper_rows and rows[k] != paper_rows[k]]
            if diff:
                ctx.fail("verdicts differ between CSV and Appendix C for %s" % diff[:10])
        return rows
    ctx.missing.add("classification/systems.csv")
    if paper_rows is None:
        raise NotDerivable("classification/systems.csv missing and no --paper with Appendix C given")
    ctx.sources.append("paper Appendix C tables (FALLBACK: classification/systems.csv missing; internal consistency only)")
    return paper_rows


def d_appc_tally(ctx, claim):
    rows = appc(ctx)
    bad = [k for k, v in rows.items() if v.startswith("?")]
    if bad:
        ctx.fail("unrecognized verdicts for %s" % bad[:5])
    c = {v: sum(1 for x in rows.values() if x == v) for v in VERDICTS}
    vals = {"total": len(rows), "outside": c["outside-other"] + c["outside-nobinding"], **c}
    return [vals[k] for k in claim["args"]["fields"]]


def d_table6_rows(ctx, claim):
    rows = claim["args"]["rows"]
    ctx.sources.append("claims.json args.rows (the TABLE 6 row list)")
    if not ctx.paper:
        ctx.notes.append("row list stored in claims.json; run with --paper to check it against the TABLE 6 comment")
        return [len(rows)]
    m = re.search(r"TABLE 6 \((\d+) rows\):.*?Include:(.*?)Re-check", ctx.paper, re.S)
    if not m:
        raise NotDerivable("TABLE 6 comment not found in the paper")
    items, depth, cur = [], 0, ""
    for ch in m.group(2):                      # split at semicolons outside parentheses
        depth += (ch == "(") - (ch == ")")
        if ch == ";" and depth == 0:
            items.append(cur)
            cur = ""
        else:
            cur += ch
    items = [x for x in items + [cur] if x.strip(" .")]
    ctx.sources.append("paper TABLE 6 comment")
    if len(items) != len(rows):
        ctx.fail("paper TABLE 6 comment lists %d rows, claims.json stores %d" % (len(items), len(rows)))
    return [len(items)]


def d_kind_unsigned(ctx, claim):
    """Section 6.4: in the kind demo both controllers deny a wrong-identity
    image and policy-controller denies an uncovered image, while Kyverno admits an unsigned image its policy does not
    cover; in R3's local-Fulcio cluster Kyverno denies an unsigned image its policy covers."""
    ev = lambda n: open(ctx.rec("unsealed/kind-demo", "evidence/%s.txt" % n), encoding="utf-8", errors="replace").read()
    denied = lambda t: "denied the request" in t
    created = lambda t: bool(re.search(r"^pod/\S+ created", t, re.M))
    ctx.sources += ["records/unsealed/kind-demo/evidence/{pc,ky}_deny_{wrongsubject,unsigned}.txt",
                    "records/unsealed/kind-demo/evidence/ky-verifyimages-namepin.yaml", "records/R3/incluster/out/C1_unsigned.txt"]
    wrong = denied(ev("pc_deny_wrongsubject")) and denied(ev("ky_deny_wrongsubject"))
    pc_uncovered = denied(ev("pc_deny_unsigned")) and "no matching policies" in ev("pc_deny_unsigned")
    ky_kind_admitted = created(ev("ky_deny_unsigned"))
    r3 = open(ctx.rec("R3", "incluster/out/C1_unsigned.txt"), encoding="utf-8", errors="replace").read()
    r3_denied = denied(r3) and "no signatures found" in r3
    return ["denied" if wrong else "not denied", "denied" if pc_uncovered else "not denied",
            "admitted" if ky_kind_admitted else "not admitted", "denied" if r3_denied else "not denied"]


DERIVE = {k[2:]: v for k, v in globals().items() if k.startswith("d_") and callable(v)}


# ------------------------------------------------------------------------------------------- comparison
def fmt_like(printed, derived, rule):
    """Return (ok, shown) for one printed value under one rule."""
    if derived is None:
        return False, "None"
    if rule == "int":
        try:
            want = int(printed.replace(",", "").rstrip("%"))
        except ValueError:
            return False, str(derived)
        ok = isinstance(derived, (int, Decimal)) and not isinstance(derived, bool) and derived == want or \
            (isinstance(derived, float) and derived.is_integer() and int(derived) == want)
        return ok, "{:,}".format(int(derived)) if isinstance(derived, (int, float, Decimal)) and not isinstance(derived, bool) else str(derived)
    if rule in ("dec",) or re.match(r"sig\d$", rule):
        p = printed.replace(",", "").rstrip("%")
        if not isinstance(derived, (int, float, Decimal)) or isinstance(derived, bool):
            return False, str(derived)
        d = Decimal(str(derived))
        if rule.startswith("sig"):
            if d == 0:
                return Decimal(p) == 0, "0"
            exp = d.adjusted() - int(rule[3:]) + 1
            q = d.scaleb(-exp).quantize(Decimal(1), ROUND_HALF_UP).scaleb(exp)
            shown = "{:,}".format(int(q)) if q == int(q) else format(q.normalize(), "f")
            return Decimal(p) == q, shown
        places = len(p.split(".")[1]) if "." in p else 0
        q = d.quantize(Decimal(1).scaleb(-places), ROUND_HALF_UP)
        shown = format(q, "f")
        if "," in printed:
            shown = "{:,}".format(q) if places else "{:,}".format(int(q))
        return format(q, "f") == p, shown
    if rule == "word":
        want = WORDS.get(printed.lower())
        return want is not None and derived == want, str(derived)
    if rule == "version":
        return str(derived).lstrip("v") == printed.lstrip("v"), str(derived)
    if rule in ("str", "date"):
        return str(derived) == printed, str(derived)
    raise ValueError("unknown rule " + rule)


def evaluate(ctx, claim):
    ctx.problems, ctx.notes, ctx.sources = [], [], []
    fn = DERIVE.get(claim["derive"])
    if fn is None:
        return "FAIL", ["unknown derivation " + claim["derive"]], []
    try:
        vals = fn(ctx, claim)
    except Withheld as e:
        if ctx.problems:
            return "FAIL", ctx.problems, []
        return "WITHHELD", [str(e)], []
    except NotDerivable as e:
        return "NOT-DERIVABLE", [str(e)], []
    except (KeyError, ValueError, IndexError, TypeError, AttributeError, ZeroDivisionError, OSError, SyntaxError,
            json.JSONDecodeError) as e:
        return "FAIL", ["derivation error: %s: %s" % (type(e).__name__, e)], []
    rules = claim["rule"] if isinstance(claim["rule"], list) else [claim["rule"]] * len(claim["printed"])
    if len(vals) != len(claim["printed"]) or len(rules) != len(claim["printed"]):
        return "FAIL", ["derivation returned %d values for %d printed" % (len(vals), len(claim["printed"]))], vals
    shown, ok = [], True
    for p, d, r in zip(claim["printed"], vals, rules):
        good, s = fmt_like(p, d, r)
        ok &= good
        shown.append(s if good else "%s(!)" % s)
    ok &= not ctx.problems
    st = "PASS" if ok else "FAIL"
    return st, ctx.problems + ctx.notes, shown


# ------------------------------------------------------------------------------------------------ seals
def read_sums(p, placeholders=False):
    """(hash, path) pairs. With placeholders=True also lines whose hash is withheld (e.g. WITHHELD-DIGEST)."""
    out = []
    for line in open(p, encoding="utf-8", errors="replace"):
        m = re.match(r"^([0-9a-f]{64})\s+\*?(.+?)\s*$", line) or \
            (re.match(r"^([A-Z][A-Z0-9_-]+)\s+\*?(.+?)\s*$", line) if placeholders else None)
        if m:
            out.append((m.group(1), os.path.normpath(m.group(2))))
    return out


HEX64 = re.compile(r"^[0-9a-f]{64}$")


META = {"SHA256SUMS", "ORIGINAL-SHA256SUMS", "SANITIZATION.tsv"}


def check_seals(root, originals):
    lines, bad = [], 0
    for cand in ("census/data/SHA256SUMS", "census/SHA256SUMS", "SHA256SUMS"):
        cp = os.path.join(root, cand)
        if os.path.exists(cp):
            base = os.path.dirname(cp)
            sums = read_sums(cp)
            nb = sum(1 for h, rel in sums if not os.path.isfile(os.path.join(base, rel)) or sha256_file(os.path.join(base, rel)) != h)
            lines.append(("PASS" if nb == 0 else "FAIL", cand, "%d/%d files match" % (len(sums) - nb, len(sums))))
            bad += nb > 0
            break
    else:
        lines.append(("INFO", "census/data", "no SHA256SUMS found for the census aggregates (not checked)"))
    rdir = os.path.join(root, "records")
    if not os.path.isdir(rdir):
        return lines + [("FAIL", "records", "records/ directory missing")], bad + 1
    runs = sorted(d for d in os.listdir(rdir) if os.path.isdir(os.path.join(rdir, d)) and d != "unsealed")
    for u in sorted(os.listdir(os.path.join(rdir, "unsealed"))) if os.path.isdir(os.path.join(rdir, "unsealed")) else []:
        lines.append(("UNSEALED", "unsealed/" + u, "no seal by design (Appendix B)"))
    for run in runs:
        d = os.path.join(rdir, run)
        msgs, ok = [], True
        sums_p = os.path.join(d, "SHA256SUMS")
        listed = set()
        if not os.path.exists(sums_p):
            lines.append(("FAIL", run, "SHA256SUMS missing"))
            bad += 1
            continue
        nbad = 0
        for h, rel in read_sums(sums_p):
            listed.add(rel)
            f = os.path.join(d, rel)
            if not os.path.isfile(f) or sha256_file(f) != h:
                nbad += 1
                if nbad <= 3:
                    msgs.append("mismatch/missing: " + rel)
        shipped = set()
        for dp, _, fs in os.walk(d, followlinks=True):
            for f in fs:
                rel = os.path.normpath(os.path.relpath(os.path.join(dp, f), d))
                if rel not in META:
                    shipped.add(rel)
        unlisted = sorted(shipped - listed)
        if nbad or unlisted:
            ok = False
        if unlisted:
            msgs.append("%d shipped file(s) not in SHA256SUMS, e.g. %s" % (len(unlisted), unlisted[0]))
        msgs.insert(0, "SHA256SUMS %d/%d" % (len(listed) - nbad, len(listed)))
        san_p, orig_p = os.path.join(d, "SANITIZATION.tsv"), os.path.join(d, "ORIGINAL-SHA256SUMS")
        if not os.path.exists(san_p) or not os.path.exists(orig_p):
            ok = False
            msgs.append("SANITIZATION.tsv or ORIGINAL-SHA256SUMS missing")
        else:
            orig_all = read_sums(orig_p, placeholders=True)
            orig = [(h, r) for h, r in orig_all if HEX64.match(h)]
            by_path = {rel: h for h, rel in orig_all}
            hashes = {h for h, _ in orig}
            cnt = {"verbatim": 0, "redacted": 0, "withheld": 0}
            vbad, seen, outside, digest_withheld = 0, set(), [], 0
            with open(san_p, encoding="utf-8", newline="") as fh:
                rd = csv.reader(fh, delimiter="\t")
                hdr = next(rd, None)
                if hdr != SAN_HEADER:
                    ok = False
                    msgs.append("SANITIZATION.tsv header %r" % hdr)
                for row in rd:
                    if not row:
                        continue
                    path, status, reason, osha, ssha = (row + [""] * 5)[:5]
                    if status.startswith("redacted"):      # e.g. "redacted (internal workspace reference)"
                        status = "redacted"
                    path = os.path.normpath(path)
                    seen.add(osha)
                    cnt[status] = cnt.get(status, 0) + 1
                    f = os.path.join(d, path)
                    in_orig = by_path.get(path) == osha or osha in hashes
                    if not HEX64.match(osha):
                        # hash withheld because it identifies a fixture: allowed for withheld rows whose path the
                        # original seal lists with the same placeholder
                        if status == "withheld" and by_path.get(path) == osha:
                            digest_withheld += 1
                            in_orig = True
                        elif status == "withheld" and osha == "-" and re.search(r"not listed in the original|never listed", reason):
                            outside.append((path, osha))
                            in_orig = True
                    elif not in_orig and re.search(r"not listed in the original|never listed", reason):
                        outside.append((path, osha))   # file the run-time seal did not cover (stated in the reason)
                        in_orig = True
                    if status == "verbatim":
                        good = in_orig and osha == ssha and os.path.isfile(f) and sha256_file(f) == osha
                    elif status == "redacted":
                        good = in_orig and osha != ssha and os.path.isfile(f) and sha256_file(f) == ssha and bool(reason)
                    elif status == "withheld":
                        good = in_orig and not os.path.exists(f) and bool(reason)
                    else:
                        good = False
                    if not good:
                        vbad += 1
                        if vbad <= 3:
                            msgs.append("SANITIZATION row fails: %s (%s)" % (path, status))
            uncovered = hashes - seen
            if vbad or uncovered:
                ok = False
            if uncovered:
                msgs.append("%d ORIGINAL-SHA256SUMS entries have no SANITIZATION row" % len(uncovered))
            msgs.append("verbatim %d, redacted %d, withheld %d" % (cnt["verbatim"], cnt["redacted"], cnt["withheld"]))
            if digest_withheld:
                msgs.append("%d withheld file(s) with the original digest withheld (placeholder in both seals)" % digest_withheld)
            if outside:
                msgs.append("%d file(s) outside the run-time seal (stated in the reason): %s" % (len(outside), ", ".join(p for p, _ in outside[:3])))
            if originals and run in ORIGINS:
                idx = {}
                for od in ORIGINS[run]:
                    base = os.path.join(originals, od)
                    for dp, _, fs in os.walk(base):
                        for f in fs:
                            full = os.path.join(dp, f)
                            idx.setdefault(os.path.normpath(os.path.relpath(full, base)), full)
                hidx = None
                miss = 0
                for h, rel in orig:
                    f = idx.get(rel)
                    if f and sha256_file(f) == h:
                        continue
                    if hidx is None:
                        hidx = {sha256_file(p) for p in idx.values()}
                    if h not in hidx:
                        miss += 1
                omiss = 0
                for path, osha in outside:
                    if HEX64.match(osha):
                        if hidx is None:
                            hidx = {sha256_file(p) for p in idx.values()}
                        omiss += osha not in hidx
                if miss or omiss:
                    ok = False
                msgs.append("originals: %d/%d ORIGINAL-SHA256SUMS entries match the unredacted files%s" % (
                    len(orig) - miss, len(orig), "; %d unsealed-at-origin row(s) do not match" % omiss if omiss else ""))
        lines.append(("PASS" if ok else "FAIL", run, "; ".join(msgs)))
        bad += not ok
    return lines, bad


# --------------------------------------------------------------------------------------------- coverage
# Exemptions. Each is a category with a justification; the checker reports which category exempted each
# token in --json output. A token covered by a claim is never counted as exempt.
EXEMPT_CONTEXT = [
    # (category, regex on the text immediately before the token, regex on the text immediately after it)
    ("structural reference (section/table/figure/listing/algorithm/condition/RQ/step numbers)",
     r"(?:Sections?|Tables?|Figures?|Listings?|Algorithm|Appendix|Conditions?|Cond\.|Rules?|rules?|Step)\s+(?:[\d.]+(?:,| and| to|,? and)?\s+)*$", r""),
    ("structural reference (section/table/figure/listing/algorithm/condition/RQ/step numbers)", r"\(part\s+(?:\d+\s+of\s+)?$", r""),
    ("identifier with a letter prefix (RQ1, M13, A01, T1V, S3, X.520, R1, SHA-256, v3, RFC 7293)", r"RFC\s+$", r""),
    ("structural reference (section/table/figure/listing/algorithm/condition/RQ/step numbers)",
     r"(?:Section|Table|Figure|Listing|TABLE|FIGURE|LISTING|Algorithm)\s*$", r""),
    ("confidence level of an interval (not a measured value)", r"Wilson\s*$", r"^%"),
    ("confidence level of an interval (not a measured value)", r"$", r"^% interval"),
    ("rate unit (per 1,000 owners)", r"per\s*$", r"^ (?:pinned )?owners"),
    ("day-of-month of a calendar date", r"$", r"^ (?:January|February|March|April|May|June|July|August|September|October|November|December) \d{4}"),
]
# Context-anchored exemptions for facts the paper takes from cited primary sources or from documents that
# are not artifact data. Each entry: (category, exact token, a substring of the surrounding text).
EXEMPT_EXPLICIT = [
    ("structural reference (Conditions 1-4 of Section 3.3)", "4", "abbreviate Conditions 1"),
    ("unit of a rate (per 1,000 owners), not a measured value", "1,000", "of every 1,000 pinned owners"),
    ("software requirement stated in Appendix B (verifier/requirements.txt)", "3.10", "Python 3.10"),
    ("software requirement stated in Appendix B (verifier/requirements.txt)", "4.5", "sigstore 4.5"),
    ("command syntax (shasum -a 256), not a measured number", "256", "shasum -a 256"),
    ("quoted wording in a figure-layout note of the paper source", "0", '"$0"'),
    ("cited primary source: GitHub repository-retirement rule [ghretire]", "100", "more than 100 clones"),
    ("cited primary source: GitHub repository-retirement rule (Appendix C cell)", "100", ">100 clones"),
    ("version of a release read but not run (help output; reference [cosign]; not artifact data)", "3.1.6", "cosign 3.1.6"),
    ("version of a release read but not run (help output; reference [ghcli]; not artifact data)", "2.106.0", "gh 2.106.0"),
    ("version of source read but not run (reference [kyverno]; not artifact data)", "1.20.0", "Kyverno 1.20.0"),
    ("version cited from a primary source (Homebrew change)", "7.0.16", "7.0.16"),
    ("version cited from a primary source (GitLab release)", "19.1", "19.1"),
    ("version cited from a primary source (GHES)", "3.20", "3.20"),
    ("Appendix C cell: documented third-party parameter (cited primary)", "48", "48 h"),
    ("Appendix C cell: documented third-party parameter (cited primary)", "7", "7-day"),
    ("Appendix C cell: documented third-party parameter (cited primary)", "45", "45–90-day"),
    ("Appendix C cell: documented third-party parameter (cited primary)", "90", "45–90-day"),
    ("Appendix C cell: documented third-party parameter (cited primary)", "24", "24-hour"),
    ("Appendix C cell: documented third-party parameter (cited primary)", "100", "100 days"),
]
EXEMPT_PATTERN_CATS = {
    "oid": "OID or OID suffix (identifier, not a quantity)",
    "ident": "identifier with a letter prefix (RQ1, M13, A01, T1V, S3, X.520, R1, SHA-256, v3, RFC 7293)",
    "year": "calendar year (date of a cited event or of the study)",
    "date": "ISO date (cited event, document date, or path component)",
    "masked": "masked span (citation key, bracketed author note, inline code, heading or list-item number, editorial comment)",
}


def prepare_paper(raw):
    """Return (normalized text, masked flags). Normalization: drop '*' and '`', collapse whitespace.
    Masked: citation keys and bracketed notes of the Markdown source, inline code, heading numbers, list-item numbers,
    editorial HTML comments (all comments except TABLE/FIGURE/LISTING/APPENDIX-C ones)."""
    mask = [False] * len(raw)

    def m(a, b):
        for i in range(a, b):
            mask[i] = True
    for mm in re.finditer(r"<!--(.*?)-->", raw, re.S):
        body = mm.group(1).lstrip()
        if not re.match(r"(TABLE|FIGURE|LISTING|APPENDIX-C)", body):
            m(mm.start(), mm.end())
    for pat in (r"\[CITE:[^\]]*\]", r"\[A\d[^\]]*\]", r"`[^`\n]*`", r"(?m)^#+ [\d.]*", r"(?m)^\s*\d+\.(?= )",
                r"(?m)^\[\^[^\]]*\]:", r"\[\^[^\]]*\]"):
        for mm in re.finditer(pat, raw):
            m(mm.start(), mm.end())
    out, omask, prev_space = [], [], False
    for ch, k in zip(raw, mask):
        if ch in "*`":
            continue
        if ch.isspace():
            if prev_space:
                continue
            ch, prev_space = " ", True
        else:
            prev_space = False
        out.append(ch)
        omask.append(k)
    return "".join(out), omask


TOKEN_RE = re.compile(
    r"(?P<date>\b\d{4}-\d{2}(?:-\d{2})?\b)"
    r"|(?P<oid>(?<![\w.])\.?\d+(?:\.\d+){5,}|(?<![\w])\.\d+\.\d+)"
    r"|(?P<version>(?<![\w.])v?\d+\.\d+\.\d+(?![\d.]))"
    r"|(?P<num>(?<![\w.,])\d{1,3}(?:,\d{3})+(?:\.\d+)?|(?<![\w.,])\d+(?:\.\d+)?)")


def tokens(text):
    for mm in TOKEN_RE.finditer(text):
        kind = mm.lastgroup
        tok = mm.group(0)
        s, e = mm.span()
        if kind == "num":
            before = text[max(0, s - 2):s]
            if re.search(r"[A-Za-z]-$", before) or (s > 0 and text[s - 1].isalpha()):
                kind = "ident"
            elif re.match(r"(?:19|20)\d{2}$", tok) and not text[e:e + 1].isdigit():
                kind = "year"
        if kind == "version" and s > 0 and text[s - 1].isalpha() and not tok.startswith("v"):
            kind = "ident"
        yield kind, tok, s, e


def shown_printed(p):
    """A printed value as displayed."""
    return p


def printed_tokens(printed):
    out = []
    for p in printed:
        for kind, tok, _, _ in tokens(" " + p + " "):
            out.append(tok.lstrip("v") if kind == "version" else tok)
        if p.lower() in WORDS:
            out.append(p.lower())
    return out


def coverage(paper_raw, claims):
    text, mask = prepare_paper(paper_raw)
    covered = {}           # token start -> claim id
    not_found = []
    for c in claims:
        ex = re.sub(r"\s+", " ", c["sentence"].replace("*", "").replace("`", "")).strip()
        hits = list(re.finditer(re.escape(ex), text))
        if not hits:
            not_found.append(c["id"])
            continue
        want = printed_tokens(c["printed"])
        for mm in hits:
            for kind, tok, s, e in tokens(mm.group(0)):
                norm = tok.lstrip("v") if kind == "version" else tok
                if norm in want:
                    covered.setdefault(mm.start() + s, c["id"])
    uncovered, exempt = [], []
    for kind, tok, s, e in tokens(text):
        if s in covered:
            continue
        ctxt = text[max(0, s - 60):e + 60]
        if any(mask[s:e]):
            exempt.append((tok, EXEMPT_PATTERN_CATS["masked"], ctxt))
            continue
        if kind in ("oid", "ident", "year", "date"):
            exempt.append((tok, EXEMPT_PATTERN_CATS[kind], ctxt))
            continue
        before, after = text[max(0, s - 40):s], text[e:e + 40]
        cat = next((c for c, b, a in EXEMPT_CONTEXT if re.search(b, before) and re.match(a or "", after)), None)
        if cat is None:
            win = text[max(0, s - 30):e + 30]
            cat = next((c for c, t, sub in EXEMPT_EXPLICIT if t == tok.lstrip("v") and sub in win), None)
        if cat:
            exempt.append((tok, cat, ctxt))
        else:
            uncovered.append((tok, ctxt))
    return uncovered, exempt, not_found


# ------------------------------------------------------------------------------------------------- main
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=os.path.dirname(HERE), help="artifact root (default: parent of check/)")
    ap.add_argument("--paper", help="author only: a Markdown version of the paper, scanned for uncovered numbers")
    ap.add_argument("--json", dest="json_out", help="write machine-readable results here")
    ap.add_argument("--originals", help="author only: root of the unredacted records (not included); resolves labelled values")
    ap.add_argument("--claims", default=os.path.join(HERE, "claims.json"))
    a = ap.parse_args(argv)
    root = os.path.abspath(a.root)
    paper = None
    if a.paper:
        paper = open(a.paper, encoding="utf-8").read()
    claims = json.load(open(a.claims, encoding="utf-8"))["claims"]
    ctx = Ctx(root, os.path.abspath(a.originals) if a.originals else None, paper)
    if ctx.originals:
        _load_origins(ctx.originals)
    result = {"root": "<root>", "mode": "originals" if a.originals else "release", "seals": [], "claims": [],
              "info": [], "uncovered": [], "not_found": [], "exempt": []}

    print("== seals")
    seal_lines, seal_bad = check_seals(root, ctx.originals)
    for st, run, msg in seal_lines:
        print("SEAL %-9s %-20s %s" % (st, run, msg))
        result["seals"].append({"status": st, "run": run, "detail": msg})

    print("\n== claims (STATUS  id  section  printed  derived  source)")
    counts = {}
    for c in claims:
        st, notes, shown = evaluate(ctx, c)
        counts[st] = counts.get(st, 0) + 1
        srcs = sorted(set(ctx.sources)) or c["sources"]
        print("%-13s  %-9s  %-6s  %s  %s  %s" % (st, c["id"], c["section"], " | ".join(map(shown_printed, c["printed"])),
                                                  " | ".join(map(str, shown)) if shown else "-", ", ".join(srcs)))
        for n in notes:
            print("               %s" % n)
        result["claims"].append({"id": c["id"], "section": c["section"], "status": st, "sentence": c["sentence"],
                                 "printed": [shown_printed(p) for p in c["printed"]], "derived": shown,
                                 "derive": c["derive"], "rule": c["rule"], "rule_text": c.get("rule_text"),
                                 "notes": notes, "sources": srcs})

    # informational: the release verifier's own benchmark and test counts
    for rel, keys in (("verifier/bench/results.json", ["handoff_size_bytes", "handoff_parts", "n",
                                                        "median_us_no_handoff", "median_us_with_handoff"]),
                      ("verifier/tests/RESULTS.json", None)):
        p = os.path.join(root, rel)
        if os.path.exists(p):
            try:
                j = json.load(open(p))
                shown = {k: j.get(k) for k in keys} if keys else j
                line = json.dumps(shown, sort_keys=True)[:400]
            except Exception as e:
                line = "unreadable: %s" % e
            print("INFO           %-30s  %s" % (rel, line))
            result["info"].append({"file": rel, "values": line})
        else:
            print("INFO           %-30s  not present" % rel)

    unc, nf = [], []
    if paper:
        print("\n== paper coverage")
        unc, exempt, nf = coverage(paper, claims)
        for cid in nf:
            print("NOT-FOUND      %-9s  claim sentence not found in the paper text" % cid)
        for tok, ctxt in unc:
            print("UNCOVERED      %-12s  ...%s..." % (tok, ctxt.strip()))
        cats = {}
        for tok, cat, _ in exempt:
            cats[cat] = cats.get(cat, 0) + 1
        for cat, n in sorted(cats.items(), key=lambda x: -x[1]):
            print("EXEMPT %5d   %s" % (n, cat))
        result["uncovered"] = [{"token": t, "context": c} for t, c in unc]
        result["not_found"] = nf
        result["exempt"] = [{"token": t, "category": c, "context": x} for t, c, x in exempt]

    print("\n== summary")
    print("claims: " + ", ".join("%s %d" % kv for kv in sorted(counts.items())))
    print("seals: %d checked, %d failing" % (len([s for s in seal_lines if s[0] in ("PASS", "FAIL")]), seal_bad))
    if paper:
        print("coverage: %d uncovered token(s), %d claim sentence(s) not found" % (len(unc), len(nf)))
    if ctx.missing:
        print("shipped files needed but missing:")
        for m in sorted(ctx.missing):
            print("  " + m)
    result["counts"], result["missing"] = counts, sorted(ctx.missing)
    result["seal_failures"] = seal_bad
    if a.json_out:
        with open(a.json_out, "w") as fh:
            json.dump(result, fh, indent=1)
    failing = sum(counts.get(k, 0) for k in ("FAIL", "NOT-DERIVABLE")) + seal_bad + len(unc) + len(nf)
    order = ["PASS", "WITHHELD", "FAIL", "NOT-DERIVABLE"]
    cov = "  UNCOVERED=%d  NOT-FOUND=%d" % (len(unc), len(nf)) if paper else ""
    print("RESULT  " + "  ".join("%s=%d" % (k, counts.get(k, 0)) for k in order) +
          "  SEAL-FAIL=%d%s  exit=%d" % (seal_bad, cov, 0 if failing == 0 else 1))
    return 0 if failing == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
