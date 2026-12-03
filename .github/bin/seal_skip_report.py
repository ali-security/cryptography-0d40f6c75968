"""seal: print a compact pytest result + skip-reason report as a CI job's last output.

The CI log reader only sees the tail of each job log, where pytest's own `-r s`
list is far above (and, on FIPS/LibreSSL legs, hundreds of lines long). This
reads the JUnit XML the test step(s) wrote and prints the totals plus one line
per skip reason, grouping reasons that share their first three words, and one
line per expected failure (xfail) naming the test and why it is expected to fail.

Several JUnit files may be passed (a suite run twice in complementary
configurations, e.g. aws-encryption-sdk-python without and with the MPL): each
pass gets its own totals line, and the skip list then only names the tests that
were skipped in EVERY pass (a test skipped in one pass but run in another ran).
"""

import collections
import re
import sys
import xml.etree.ElementTree as ET

backend_re = re.compile(r"\s*\(?<\w+Backend\([^)]*\)>\)?")

# Why a downstream test is an expected failure, for xfail markers that carry no
# reason string in the downstream's own source (matched against the test id).
XFAIL_WHY = {
    "test_get_key_details[": (
        "sigstore-python negative case: an unsupported key (e.g. EC SECP192R1) must NOT yield "
        "PublicKeyDetails; upstream marks it xfail(strict=True), so it passes only when the key is rejected"
    ),
    "test_verifier_verify_no_inclusion_promise_and_integrated_time[fields_to_delete2]": (
        "sigstore-python: bundle keeps inclusionPromise but drops integratedTime, which the test documents "
        "must fail verification (integratedTime is required to verify the inclusionPromise)"
    ),
    "test_verifier_fail_expiry": (
        "sigstore-python staging test marked xfail upstream (FIXME: expiry cannot be mocked)"
    ),
    "test_version_from_material_description": (
        "dynamodb-encryption-sdk placeholder for an unimplemented feature: body is `assert False` under "
        "xfail(strict=True)"
    ),
}

# Context for skip reasons that come from the downstream test command cryptography itself ships.
SKIP_WHY = {
    "`--skip-online` flag": (
        "cryptography's .github/downstream.d/sigstore-python.sh runs `pytest test/unit --skip-online` by "
        "design; these tests are marked online/staging/production and call the live Sigstore "
        "Fulcio/Rekor/TUF/OIDC services rather than exercising cryptography"
    ),
}


def load(path):
    try:
        root = ET.parse(path).getroot()
    except (FileNotFoundError, ET.ParseError):
        return None
    totals = collections.Counter()
    cases = {}
    for case in root.iter("testcase"):
        test_id = "{}::{}".format(case.get("classname", ""), case.get("name", ""))
        outcome, reason = "passed", ""
        if case.find("failure") is not None:
            outcome = "failed"
        elif case.find("error") is not None:
            outcome = "error"
        else:
            skipped = case.find("skipped")
            if skipped is not None:
                reason = skipped.get("message") or (skipped.text or "")
                reason = backend_re.sub("", reason).strip()
                if skipped.get("type") == "pytest.xfail":
                    outcome = "xfailed"
                    reason = re.sub(r"^xfail\b:?\s*", "", reason)
                else:
                    outcome = "skipped"
        totals[outcome] += 1
        cases[test_id] = (outcome, reason)
    return totals, cases


def why(table, text):
    for key, explanation in table.items():
        if key in text:
            return explanation
    return ""


RANK = {"failed": 0, "error": 0, "passed": 1, "xfailed": 2, "skipped": 3}

print("=" * 28 + " seal: pytest results " + "=" * 28)
passes = []
for path in sys.argv[1:]:
    loaded = load(path)
    if loaded is not None:
        passes.append((path, loaded))
if not passes:
    print("seal: no JUnit report found (this leg ran no pytest session)")
    sys.exit(0)

for path, (totals, _) in passes:
    label = " [{}]".format(path) if len(passes) > 1 else ""
    print(
        "seal{}: {} passed, {} failed, {} errors, {} skipped, {} xfailed ({} tests)".format(
            label, totals["passed"], totals["failed"], totals["error"], totals["skipped"],
            totals["xfailed"], sum(totals.values()),
        )
    )

# Merge passes: a test counts as run if any pass ran it (a failure in any pass wins).
merged = {}
for _, (_, cases) in passes:
    for test_id, (outcome, reason) in cases.items():
        prev = merged.get(test_id)
        if prev is None or RANK[outcome] < RANK[prev[0]]:
            merged[test_id] = (outcome, reason)
if len(passes) > 1:
    outcomes = collections.Counter(o for o, _ in merged.values())
    print(
        "seal: across all {} passes: {} distinct tests - {} passed in at least one pass, {} failed, "
        "{} errors, {} skipped in every pass, {} xfailed".format(
            len(passes), len(merged), outcomes["passed"], outcomes["failed"], outcomes["error"],
            outcomes["skipped"], outcomes["xfailed"],
        )
    )

reasons = collections.Counter(r or "(no reason given)" for o, r in merged.values() if o == "skipped")
print("seal: skip reasons ({} distinct, grouped by leading words):".format(len(reasons)))
groups = collections.OrderedDict()
for reason, count in reasons.most_common():
    words = reason.split()
    prefix = " ".join(words[:3])
    group = groups.setdefault(prefix, [0, collections.Counter()])
    group[0] += count
    group[1][" ".join(words[3:])] += count
for prefix, (count, rests) in sorted(groups.items(), key=lambda kv: -kv[1][0]):
    if len(rests) == 1:
        (rest,) = rests
        line = "SKIPPED [{}] {} {}".format(count, prefix, rest).rstrip()
    else:
        detail = "; ".join("{} x{}".format(r or "(as is)", c) for r, c in rests.most_common())
        line = "SKIPPED [{}] {} ...: {}".format(count, prefix, detail)
    note = why(SKIP_WHY, line)
    print(line + (" -- seal: " + note if note else ""))

xfails = sorted((t, r) for t, (o, r) in merged.items() if o == "xfailed")
if xfails:
    print(
        "seal: expected failures ({}), each declared with @pytest.mark.xfail in the test's own source:".format(
            len(xfails)
        )
    )
    for test_id, reason in xfails:
        note = reason or why(XFAIL_WHY, test_id) or "xfail marker without a reason string"
        print("XFAIL {} -- {}".format(test_id, note))
