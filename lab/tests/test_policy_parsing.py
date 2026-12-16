import pytest

from iamlogic import UnsupportedPolicyError, parse_policy


def doc(**statement):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", **statement}]}


def test_account_principals_are_normalised():
    p = parse_policy(doc(Principal={"AWS": ["111122223333", "arn:aws:iam::444455556666:root",
                                            "arn:aws:iam::111122223333:role/R"]},
                         Action="s3:GetObject", Resource="*"))
    principal = p.statements[0].principal
    assert principal.accounts == ("111122223333", "444455556666")
    assert principal.arns == ("arn:aws:iam::111122223333:role/R",)


def test_missing_resource_means_everything():
    assert parse_policy(doc(Action="*")).statements[0].resources == ("*",)


def test_not_resource_leaves_resource_unset():
    s = parse_policy(doc(Action="*", NotResource="arn:aws:s3:::x")).statements[0]
    assert s.resources is None and s.not_resources == ("arn:aws:s3:::x",)


@pytest.mark.parametrize("statement", [
    {"Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringEquals": {"aws:TagKeys": "a"}}},
    {"Action": "*", "Resource": "*", "Condition": {"DateGreaterThan": {"aws:CurrentTime": "2026-01-01"}}},
    {"Action": "*", "Resource": "arn:aws:s3:::home/${aws:username}/*"},
    {"Action": "*", "Resource": "*", "Unknown": 1},
    {"Resource": "*"},
])
def test_unsupported_features_are_rejected_not_ignored(statement):
    with pytest.raises(UnsupportedPolicyError):
        parse_policy(doc(**statement)) if "${" not in str(statement) else _encode(statement)


def _encode(statement):
    from iamlogic import Analyzer
    Analyzer().allows(parse_policy(doc(**statement)))
