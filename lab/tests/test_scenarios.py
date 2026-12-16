"""The known outcome of every exercise question.

These are the answers the instructor guide relies on. If a change to the
library, a policy or a solver version changes any of them, this file fails.
"""

from iamlogic import Analyzer, And, Implies, Not, Request, load_policy, parse_policy

ACME, PARTNER = "111122223333", "444455556666"


def actions(requests):
    return {q.action for q in requests}


# -- Exercise 1 ----------------------------------------------------------------

def test_ex1_handbook_policy_works_as_intended(az):
    p, r = load_policy("staff_handbook"), az.req
    bob = f"arn:aws:iam::{ACME}:user/bob"  # the two requests evaluated by hand in Part A
    assert az.check(p, Request(bob, "s3:GetObject", "arn:aws:s3:::acme-handbook/leave.pdf"))
    assert not az.check(p, Request(bob, "s3:GetObject", "arn:aws:s3:::acme-handbook/drafts/2027-plan.pdf"))
    allowed = az.allows(p)
    assert az.find(allowed)
    assert not az.find(And(allowed, r.resource_matches("arn:aws:s3:::acme-handbook/drafts/*")))
    assert not az.find(And(allowed, r.action_is("s3:PutObject")))
    assert az.find(And(allowed, r.action_is("s3:GetObject")))


# -- Exercise 2 ----------------------------------------------------------------

def test_ex2_tests_pass_but_proof_fails(az):
    p, r = load_policy("analyst_reports"), az.req
    alice = f"arn:aws:iam::{ACME}:user/alice"
    assert az.check(p, Request(alice, "s3:GetObject", "arn:aws:s3:::acme-reports/2026-Q1.pdf"))
    assert not az.check(p, Request(alice, "s3:DeleteBucket", "arn:aws:s3:::acme-reports"))
    read_only = r.action_is("s3:GetObject", "s3:ListBucket")
    assert not az.prove_allowed_only_if(p, read_only)
    leaks = az.find_all(And(az.allows(p), Not(read_only)), limit=20)
    assert actions(leaks) == {"s3:PutObject", "s3:DeleteObject", "s3:RestoreObject", "s3:ReplicateObject"}


def test_ex2_fixed_policy_is_proved(az):
    fixed = parse_policy({"Statement": [{  # the fix students write in Part D
        "Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetObject"],
        "Resource": ["arn:aws:s3:::acme-reports", "arn:aws:s3:::acme-reports/*"]}]})
    r = az.req
    assert az.prove_allowed_only_if(fixed, r.action_is("s3:GetObject", "s3:ListBucket"))
    assert az.prove_allowed_only_if(fixed, r.resource_matches("arn:aws:s3:::acme-reports",
                                                              "arn:aws:s3:::acme-reports/*"))
    assert az.find(And(az.allows(fixed), r.action_is("s3:GetObject"),
                       r.resource_matches("arn:aws:s3:::acme-reports/*")))
    assert az.find(And(az.allows(fixed), r.action_is("s3:ListBucket"),
                       r.resource_matches("arn:aws:s3:::acme-reports")))


def test_ex2_read_only_fix_that_drops_listing(az):
    # Question D3: the proof still passes, only the listing check exposes the lost access
    get_only = parse_policy({"Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject"],
        "Resource": ["arn:aws:s3:::acme-reports", "arn:aws:s3:::acme-reports/*"]}]})
    r = az.req
    assert az.prove_allowed_only_if(get_only, r.action_is("s3:GetObject", "s3:ListBucket"))
    assert az.find(And(az.allows(get_only), r.action_is("s3:GetObject"),
                       r.resource_matches("arn:aws:s3:::acme-reports/*")))
    assert not az.find(And(az.allows(get_only), r.action_is("s3:ListBucket"),
                           r.resource_matches("arn:aws:s3:::acme-reports")))


# -- Policy comparison (library API; available for the lecture, not used in the exercises) ---------------

def test_compare_finds_refactoring_is_more_permissive(az):
    old, new, r = load_policy("data_original"), load_policy("data_refactored"), az.req
    added = actions(az.compare(old, new, limit=100))
    assert {"s3:PutBucketPolicy", "s3:PutBucketAcl", "s3:PutLifecycleConfiguration"} <= added
    assert not any(a.startswith("s3:Delete") for a in added)
    assert az.find(And(az.allows(new), r.action_is("s3:PutObject"),
                       r.resource_matches("arn:aws:s3:::acme-data/archive/*")))
    assert az.compare(new, old) == []


def test_equivalent_policies(az):
    old = load_policy("data_original")
    assert az.equivalent(old, parse_policy(old.source))
    assert not az.equivalent(old, load_policy("data_refactored"))


# -- Exercise 3 ----------------------------------------------------------------

def _external_read(az, policy):
    r = az.req
    return And(az.allows(policy), Not(r.account_in(ACME)), r.action_is("s3:GetObject"))


INTENDED = ("arn:aws:s3:::acme-web/public/*", "arn:aws:s3:::acme-web/logs/2026-??/*")


def test_ex3_public_prefix_leaks(az):
    web, r = load_policy("web_bucket"), az.req
    res = az.prove(Implies(_external_read(az, web), r.resource_matches(*INTENDED)))
    assert res.status == "sat" and res.request.resource.startswith("arn:aws:s3:::acme-web/public")
    assert az.check(web, Request("arn:aws:iam::999988887777:user/eve", "s3:GetObject",
                                 "arn:aws:s3:::acme-web/public-backup/db.sql"))
    assert az.find(And(_external_read(az, web), r.resource_matches("arn:aws:s3:::acme-web/*.sql")))
    assert not az.find(And(_external_read(az, web), r.resource_matches("arn:aws:s3:::acme-web/private/*")))


def test_ex3_question_mark_is_any_character(az):
    web, r = load_policy("web_bucket"), az.req
    months = [f"arn:aws:s3:::acme-web/logs/2026-{m:02d}/*" for m in range(1, 13)]
    assert az.find(And(az.allows(web), r.account_in(PARTNER),
                       r.resource_matches("arn:aws:s3:::acme-web/logs/*"), Not(r.resource_matches(*months))))


def test_ex3_fixed_policy(az):
    doc = load_policy("web_bucket").source
    doc = {**doc, "Statement": [{**doc["Statement"][0], "Resource": "arn:aws:s3:::acme-web/public/*"},
                                *doc["Statement"][1:]]}
    fixed, r = parse_policy(doc), az.req
    assert az.prove(Implies(_external_read(az, fixed), r.resource_matches(*INTENDED)))
    # Task D2: the stricter property with the twelve months still fails because of `??`
    months = [f"arn:aws:s3:::acme-web/logs/2026-{m:02d}/*" for m in range(1, 13)]
    exact = r.resource_matches("arn:aws:s3:::acme-web/public/*", *months)
    res = az.prove(Implies(_external_read(az, fixed), exact))
    assert res.status == "sat" and "/logs/2026-" in res.request.resource
    # listing the months in the policy (Question C2) makes it hold
    doc2 = {**doc, "Statement": [doc["Statement"][0], {**doc["Statement"][1], "Resource": months},
                                 *doc["Statement"][2:]]}
    assert az.prove(Implies(_external_read(az, parse_policy(doc2)), exact))


# -- Conditions (library; covered in the lecture, not used in the exercises) ---------------

FINANCE_ROLE = f"arn:aws:iam::{ACME}:role/Finance"


def test_conditions_tls_and_office_writes_hold(az):
    fin, r = load_policy("finance_bucket"), az.req
    assert az.prove_allowed_only_if(fin, r.secure_transport())
    assert az.prove(Implies(And(az.allows(fin), r.action_is("s3:PutObject")), r.source_ip_in("203.0.113.0/24")))


def test_conditions_ifexists_lets_orgless_principals_in(az):
    fin, r = load_policy("finance_bucket"), az.req
    res = az.prove_allowed_only_if(fin, r.in_org("o-acme1234") | r.principal_is(FINANCE_ROLE))
    assert res.status == "sat" and res.request.context["aws:PrincipalOrgID"] is None


def test_conditions_fixed_condition(az):
    doc = load_policy("finance_bucket").source
    first = {**doc["Statement"][0], "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-acme1234"}}}
    fixed, r = parse_policy({**doc, "Statement": [first, *doc["Statement"][1:]]}), az.req
    assert az.prove_allowed_only_if(fixed, r.in_org("o-acme1234") | r.principal_is(FINANCE_ROLE))
    assert az.find(And(az.allows(fixed), r.in_org("o-acme1234"), r.action_is("s3:GetObject")))
    assert not az.check(fixed, Request(FINANCE_ROLE, "s3:PutObject", "arn:aws:s3:::acme-finance/q3.xlsx",
                                       {"aws:SourceIp": "198.51.100.7"}))


# -- Exercise 4 ----------------------------------------------------------------

def test_ex4_closed_world_proof_breaks_in_open_world():
    p = load_policy("reports_denylist")
    closed, opened = Analyzer(), Analyzer(closed_actions=False)
    assert closed.prove_allowed_only_if(p, closed.req.action_is("s3:GetObject"))
    res = opened.prove_allowed_only_if(p, opened.req.action_is("s3:GetObject"))
    assert res.status == "sat" and res.request.action.endswith("object")


def test_ex4_buggy_encoder_hides_the_backup_leak():
    from iamlogic.buggy import BuggyAnalyzer
    from iamlogic.concrete import evaluate
    web = load_policy("web_bucket")
    results = []
    for a in (Analyzer(), BuggyAnalyzer()):
        q = a.req
        results.append(a.find(And(a.allows(web), Not(q.account_in(ACME)), q.action_is("s3:GetObject"),
                                  q.resource_matches("arn:aws:s3:::acme-web/public-backup/*"))))
    assert results[0] and not results[1]
    eve = "arn:aws:iam::999988887777:user/eve"
    css = Request(eve, "s3:GetObject", "arn:aws:s3:::acme-web/public/css/site.css")
    hr = Request(eve, "s3:GetObject", "arn:aws:s3:::acme-web/private/hr.csv")
    assert BuggyAnalyzer().check(web, css) != evaluate(web, css)
    assert BuggyAnalyzer().check(web, hr) == evaluate(web, hr)


# -- Assessment ----------------------------------------------------------------

HARBOUR, UNIVERSITY = "777788889999", "123456789012"
STEWARD = f"arn:aws:iam::{HARBOUR}:role/DataSteward"
SITE, SHARED, RAW = (f"arn:aws:s3:::harbour-study/{p}/*" for p in ("site", "shared", "raw"))


def study_policy(university_action=None, deny_action=None, extra=None):
    """policies/study_data.json, optionally with one of the fixes students might make."""
    import json
    from pathlib import Path
    d = json.loads((Path(__file__).resolve().parent.parent / "policies" / "study_data.json").read_text())
    if university_action:
        d["Statement"][1]["Action"] = university_action
    if deny_action:
        d["Statement"][3]["Action"] = deny_action
    if extra:
        d["Statement"].append(extra)
    return parse_policy(d)


def requirements(p, a):
    """(R1, R2, R3 hold?, (R4 queries found?))"""
    r, allowed = a.req, a.allows(p)
    r1 = a.prove_allowed_only_if(p, r.account_in(HARBOUR) | r.action_is("s3:GetObject")).proved
    r2 = a.prove_allowed_only_if(p, r.account_in(HARBOUR) | r.resource_matches(SITE)
                                 | (r.account_in(UNIVERSITY) & r.resource_matches(SHARED))).proved
    r3 = not a.find(And(allowed, r.resource_matches(RAW), r.action_is("s3:GetObject", "s3:GetObjectVersion"),
                        Not(r.principal_is(STEWARD))))
    r4 = tuple(bool(a.find(And(allowed, who, r.action_is("s3:GetObject"), r.resource_matches(where))))
               for who, where in ((Not(r.account_in(HARBOUR, UNIVERSITY)), SITE),
                                  (r.account_in(UNIVERSITY), SHARED), (r.principal_is(STEWARD), RAW)))
    return r1, r2, r3, r4


def test_assessment_part_a_requests(az):
    p = study_policy()
    raw = "arn:aws:s3:::harbour-study/raw/p001.csv"
    assert az.check(p, Request("arn:aws:iam::999988887777:user/eve", "s3:GetObject",
                               "arn:aws:s3:::harbour-study/site/index.html"))
    assert not az.check(p, Request(f"arn:aws:iam::{UNIVERSITY}:user/lee", "s3:GetObject", raw))
    assert not az.check(p, Request(f"arn:aws:iam::{HARBOUR}:user/sam", "s3:GetObject", raw))


def test_assessment_original_policy_fails_r1_and_r3(az):
    p, r = study_policy(), az.req
    assert requirements(p, az) == (False, True, False, (True, True, True))
    extra = az.find_all(And(az.allows(p), Not(r.account_in(HARBOUR) | r.action_is("s3:GetObject"))), limit=30)
    assert actions(extra) == {"s3:GetObjectAcl", "s3:GetObjectLegalHold", "s3:GetObjectRetention",
                              "s3:GetObjectTagging", "s3:GetObjectVersion"}
    leak = az.find(And(az.allows(p), r.resource_matches(RAW), r.action_is("s3:GetObject", "s3:GetObjectVersion"),
                       Not(r.principal_is(STEWARD))))
    assert leak.request.action == "s3:GetObjectVersion"


def test_assessment_model_fix_holds_in_both_worlds():
    p = study_policy("s3:GetObject", ["s3:GetObject", "s3:GetObjectVersion"])
    for closed in (True, False):
        assert requirements(p, Analyzer(closed_actions=closed)) == (True, True, True, (True, True, True))


def test_assessment_deny_list_fix_only_holds_in_closed_world():
    deny_extras = {"Effect": "Deny", "Principal": {"AWS": f"arn:aws:iam::{UNIVERSITY}:root"},
                   "Action": ["s3:GetObjectAcl", "s3:GetObjectLegalHold", "s3:GetObjectRetention",
                              "s3:GetObjectTagging", "s3:GetObjectVersion"],
                   "Resource": "arn:aws:s3:::harbour-study/*"}
    p = study_policy(None, ["s3:GetObject", "s3:GetObjectVersion"], deny_extras)
    assert requirements(p, Analyzer())[0]
    assert not requirements(p, Analyzer(closed_actions=False))[0]
