import json, os, sys, collections
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import pytest
from localca import LocalCA


@pytest.fixture(scope="session")
def ca():
    return LocalCA()


@pytest.fixture(scope="session")
def other_ca():
    return LocalCA("unrelated-ca")


_outcomes = collections.Counter()
_by_file = collections.defaultdict(collections.Counter)


def pytest_runtest_logreport(report):
    if report.when == "call" or (report.when == "setup" and report.outcome != "passed"):
        f = report.nodeid.split("::")[0]
        _outcomes[report.outcome] += 1
        _by_file[f][report.outcome] += 1


def pytest_sessionfinish(session, exitstatus):
    out = os.environ.get("NAKVERIFY_RESULTS")
    if out:
        import real
        json.dump({"outcomes": dict(_outcomes), "by_file": {k: dict(v) for k, v in sorted(_by_file.items())},
                   "exitstatus": int(exitstatus),
                   "real_bundles": not real.needs_originals.args[0]}, open(out, "w"), indent=1)
