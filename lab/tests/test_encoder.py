"""Unit tests for the encoding and differential tests against the concrete evaluator."""

import random

import pytest
import z3

from iamlogic import Request, load_policy, parse_policy, wildcard_to_regex
from iamlogic.actions import CATALOGUE, S3_OBJECT_ACTIONS
from iamlogic.concrete import evaluate, wildcard_match

ALICE = "arn:aws:iam::111122223333:user/alice"


@pytest.mark.parametrize("pattern,value,expected", [
    ("a*c", "abbbc", True), ("a*c", "ac", True), ("a*c", "ab", False),
    ("a?c", "abc", True), ("a?c", "ac", False), ("??", "ab", True), ("??", "a", False),
    ("x/*", "x/a/b:c", True), ("", "", True), ("", "a", False), ("a.c", "abc", False),
])
def test_wildcard_regex_agrees_with_python(pattern, value, expected):
    assert wildcard_match(pattern, value) is expected
    s = z3.Solver()
    s.add(z3.InRe(z3.StringVal(value), wildcard_to_regex(pattern)))
    assert (s.check() == z3.sat) is expected


def test_deny_overrides_allow(az):
    p = parse_policy({"Statement": [
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
        {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"}]})
    assert az.check(p, Request(ALICE, "s3:GetObject", "arn:aws:s3:::b/k"))
    assert not az.check(p, Request(ALICE, "s3:DeleteObject", "arn:aws:s3:::b/k"))


def test_actions_are_case_insensitive(az):
    p = parse_policy({"Statement": [{"Effect": "Allow", "Action": "S3:getobject", "Resource": "*"}]})
    assert az.check(p, Request(ALICE, "s3:GetObject", "arn:aws:s3:::b/k"))


def test_missing_key_semantics(az):
    p = parse_policy({"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*",
         "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}},
        {"Effect": "Allow", "Principal": "*", "Action": "s3:PutObject", "Resource": "*",
         "Condition": {"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-1"}}},
        {"Effect": "Allow", "Principal": "*", "Action": "s3:DeleteObject", "Resource": "*",
         "Condition": {"StringNotEquals": {"aws:PrincipalOrgID": "o-1"}}}]})
    no_org = {}
    assert not az.check(p, Request(ALICE, "s3:GetObject", "arn:aws:s3:::b/k", no_org))
    assert az.check(p, Request(ALICE, "s3:PutObject", "arn:aws:s3:::b/k", no_org))
    assert az.check(p, Request(ALICE, "s3:DeleteObject", "arn:aws:s3:::b/k", no_org))


def test_ip_ranges(az):
    p = parse_policy({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*",
                                     "Condition": {"IpAddress": {"aws:SourceIp": "10.1.0.0/16"}}}]})
    inside = Request(ALICE, "s3:GetObject", "arn:aws:s3:::b/k", {"aws:SourceIp": "10.1.255.3"})
    outside = Request(ALICE, "s3:GetObject", "arn:aws:s3:::b/k", {"aws:SourceIp": "10.2.0.1"})
    assert az.check(p, inside) and not az.check(p, outside)


def test_requests_outside_the_domain_are_rejected(az):
    with pytest.raises(ValueError):  # object action on a bucket ARN
        az.check(load_policy("analyst_reports"), Request(ALICE, "s3:GetObject", "arn:aws:s3:::acme-reports"))


def test_smtlib_is_accepted_by_both_solvers(az):
    from iamlogic import cross_check
    answers = cross_check(az.smtlib(az.allows(load_policy("finance_bucket"))))
    assert {a.status for a in answers.values()} == {"sat"}


# -- differential testing: solver-based check vs. plain-Python evaluator -------

PRINCIPALS = ["arn:aws:iam::111122223333:user/alice", "arn:aws:iam::111122223333:role/Finance",
              "arn:aws:iam::111122223333:role/WebDeploy", "arn:aws:iam::111122223333:role/DataEngineer",
              "arn:aws:iam::111122223333:role/Auditor", "arn:aws:iam::222233334444:root",
              "arn:aws:iam::444455556666:user/bob", "arn:aws:iam::999988887777:root"]
BUCKETS = ["acme-reports", "acme-data", "acme-web", "acme-finance", "acme-web-old"]
KEYS = ["a.pdf", "archive/x", "archive/", "public/index.html", "public-backup/db.sql", "public",
        "logs/2026-03/x", "logs/2026-AA/x", "shared/f", "private/secret"]


def random_requests(rng, n):
    for _ in range(n):
        action = rng.choice(CATALOGUE["s3"])
        bucket = rng.choice(BUCKETS)
        resource = (f"arn:aws:s3:::{bucket}/{rng.choice(KEYS)}" if action in S3_OBJECT_ACTIONS
                    else f"arn:aws:s3:::{bucket}")
        context = {"aws:SecureTransport": rng.random() < 0.8}
        if rng.random() < 0.6:
            context["aws:SourceIp"] = rng.choice(["203.0.113.7", "198.51.100.1"])
        if rng.random() < 0.5:
            context["aws:PrincipalOrgID"] = rng.choice(["o-acme1234", "o-other"])
        yield Request(rng.choice(PRINCIPALS), f"s3:{action}", resource, context)


POLICIES = ["analyst_reports", "data_original", "data_refactored", "web_bucket", "finance_bucket",
            "reports_denylist"]


@pytest.mark.parametrize("name", POLICIES)
def test_encoder_agrees_with_concrete_evaluator(az, name):
    policy = load_policy(name)
    rng = random.Random(name)
    for request in random_requests(rng, 40):
        assert az.check(policy, request) == evaluate(policy, request), request
