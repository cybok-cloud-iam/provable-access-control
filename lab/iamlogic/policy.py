"""Parsing IAM policy documents (JSON) into a small, explicit data model.

Only the fragment of the IAM policy language used in the exercises is
supported. Anything outside that fragment raises ``UnsupportedPolicyError``
rather than being silently ignored: an encoder that quietly drops a clause
would produce "proofs" about a different policy from the one you wrote.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


class UnsupportedPolicyError(ValueError):
    """The policy uses a feature outside the fragment this lab models."""


# Condition operators we model. "IfExists" variants are handled separately.
STRING_OPS = {"StringEquals", "StringNotEquals", "StringLike", "StringNotLike"}
ARN_OPS = {"ArnEquals", "ArnNotEquals", "ArnLike", "ArnNotLike"}
IP_OPS = {"IpAddress", "NotIpAddress"}
BOOL_OPS = {"Bool"}
NULL_OPS = {"Null"}
NEGATED_OPS = {"StringNotEquals", "StringNotLike", "ArnNotEquals", "ArnNotLike", "NotIpAddress"}
SUPPORTED_OPS = STRING_OPS | ARN_OPS | IP_OPS | BOOL_OPS | NULL_OPS


@dataclass(frozen=True)
class Principal:
    """The ``Principal`` element of a resource-based policy.

    ``wildcard`` means ``"*"`` (everyone). ``accounts`` holds 12-digit account
    IDs (from ``"123456789012"`` or ``"arn:aws:iam::123456789012:root"``);
    ``arns`` holds specific user/role ARNs.
    """

    wildcard: bool = False
    accounts: tuple[str, ...] = ()
    arns: tuple[str, ...] = ()
    services: tuple[str, ...] = ()


@dataclass(frozen=True)
class Condition:
    operator: str          # e.g. "StringLike" (without the IfExists suffix)
    key: str               # e.g. "aws:PrincipalOrgID"
    values: tuple[str, ...]
    if_exists: bool = False


@dataclass(frozen=True)
class Statement:
    effect: str                                  # "Allow" or "Deny"
    sid: str = ""
    actions: tuple[str, ...] | None = None       # Action
    not_actions: tuple[str, ...] | None = None   # NotAction
    resources: tuple[str, ...] | None = None     # Resource
    not_resources: tuple[str, ...] | None = None  # NotResource
    principal: Principal | None = None           # Principal (resource policies)
    not_principal: Principal | None = None       # NotPrincipal
    conditions: tuple[Condition, ...] = ()


@dataclass(frozen=True)
class Policy:
    statements: tuple[Statement, ...]
    name: str = "policy"
    source: dict = field(default_factory=dict, compare=False, repr=False)

    def __str__(self) -> str:
        return json.dumps(self.source, indent=2) if self.source else repr(self)


def _as_tuple(value) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return tuple(value)
    raise UnsupportedPolicyError(f"expected a string or list of strings, got {value!r}")


def _parse_principal(value) -> Principal:
    if value == "*":
        return Principal(wildcard=True)
    if not isinstance(value, dict):
        raise UnsupportedPolicyError(f"unsupported Principal: {value!r}")
    accounts, arns, services, wildcard = [], [], [], False
    for kind, entries in value.items():
        for entry in _as_tuple(entries):
            if kind == "AWS":
                if entry == "*":
                    wildcard = True
                elif entry.isdigit() and len(entry) == 12:
                    accounts.append(entry)
                elif entry.startswith("arn:aws:iam::") and entry.endswith(":root"):
                    accounts.append(entry.split(":")[4])
                elif entry.startswith("arn:aws:iam::"):
                    arns.append(entry)
                else:
                    raise UnsupportedPolicyError(f"unsupported AWS principal: {entry!r}")
            elif kind == "Service":
                services.append(entry)
            else:
                raise UnsupportedPolicyError(f"unsupported principal type: {kind!r}")
    return Principal(wildcard, tuple(accounts), tuple(arns), tuple(services))


def _parse_conditions(block) -> tuple[Condition, ...]:
    if not isinstance(block, dict):
        raise UnsupportedPolicyError(f"Condition must be an object, got {block!r}")
    conditions = []
    for op_name, keys in block.items():
        if op_name.startswith(("ForAnyValue:", "ForAllValues:")):
            raise UnsupportedPolicyError(
                f"multi-valued condition operator {op_name!r} is not modelled in this lab")
        if_exists = op_name.endswith("IfExists")
        operator = op_name[: -len("IfExists")] if if_exists else op_name
        if operator not in SUPPORTED_OPS:
            raise UnsupportedPolicyError(f"unsupported condition operator: {op_name!r}")
        if not isinstance(keys, dict):
            raise UnsupportedPolicyError(f"condition {op_name!r} must map keys to values")
        for key, values in keys.items():
            conditions.append(Condition(operator, key, _as_tuple(values), if_exists))
    return tuple(conditions)


_KNOWN_STATEMENT_KEYS = {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource",
                         "Principal", "NotPrincipal", "Condition"}


def _parse_statement(raw: dict) -> Statement:
    unknown = set(raw) - _KNOWN_STATEMENT_KEYS
    if unknown:
        raise UnsupportedPolicyError(f"unknown statement element(s): {sorted(unknown)}")
    effect = raw.get("Effect")
    if effect not in ("Allow", "Deny"):
        raise UnsupportedPolicyError(f"Effect must be Allow or Deny, got {effect!r}")
    if ("Action" in raw) == ("NotAction" in raw):
        raise UnsupportedPolicyError("a statement needs exactly one of Action / NotAction")
    if "Resource" in raw and "NotResource" in raw:
        raise UnsupportedPolicyError("a statement cannot have both Resource and NotResource")

    def opt(key):
        return _as_tuple(raw[key]) if key in raw else None

    return Statement(
        effect=effect,
        sid=raw.get("Sid", ""),
        actions=opt("Action"),
        not_actions=opt("NotAction"),
        # A statement with neither Resource nor NotResource (e.g. in an SCP or a
        # trust policy) applies to every resource.
        resources=opt("Resource") if "Resource" in raw else (None if "NotResource" in raw else ("*",)),
        not_resources=opt("NotResource"),
        principal=_parse_principal(raw["Principal"]) if "Principal" in raw else None,
        not_principal=_parse_principal(raw["NotPrincipal"]) if "NotPrincipal" in raw else None,
        conditions=_parse_conditions(raw.get("Condition", {})),
    )


def parse_policy(document: dict | str, name: str = "policy") -> Policy:
    """Parse a policy from a dict or a JSON string."""
    if isinstance(document, str):
        document = json.loads(document)
    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise UnsupportedPolicyError("policy must contain a non-empty Statement list")
    return Policy(tuple(_parse_statement(s) for s in statements), name, document)


POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"


def load_policy(path: str | Path) -> Policy:
    """Load a policy from a JSON file.

    A bare name such as ``"analyst_reports"``
    is looked up in the lab's ``policies/`` directory.
    """
    path = Path(path)
    if not path.exists() and path.suffix == "":
        path = POLICY_DIR / f"{path}.json"
    return parse_policy(json.loads(path.read_text()), name=path.stem)
