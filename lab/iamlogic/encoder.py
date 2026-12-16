"""Translating IAM policies into SMT formulas (Z3).

The central idea, following AWS Zelkova: a policy denotes the *set of requests*
it allows. We describe an arbitrary request with symbolic variables

    principal, principal_account, action, resource, and context keys

and turn a policy into a Boolean formula ``allows(request)`` over those
variables. Questions about *all* requests then become satisfiability questions
that an SMT solver can answer.

Theories used:
  * strings and regular expressions: ARNs, action names and the IAM ``*`` /
    ``?`` wildcards;
  * 32-bit bit-vectors: IP addresses and CIDR ranges;
  * Booleans: everything else.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

import z3

from .actions import CATALOGUE, S3_OBJECT_ACTIONS
from .policy import (ARN_OPS, BOOL_OPS, IP_OPS, NEGATED_OPS, NULL_OPS, Condition, Policy,
                     Principal, Statement, UnsupportedPolicyError)

STR = z3.StringSort()
RE = z3.ReSort(STR)
ANY_CHAR = z3.AllChar(RE)


def _and(fs: list) -> z3.BoolRef:
    """Conjunction without trivial ``true`` parts; plain ``true`` when empty.

    (Z3 would print an empty ``And`` as ``(and)``, which is not valid SMT-LIB, and
    leftover constants make the formulas harder to read.)
    """
    if any(z3.is_false(f) for f in fs):
        return z3.BoolVal(False)
    fs = [f for f in fs if not z3.is_true(f)]
    return z3.BoolVal(True) if not fs else fs[0] if len(fs) == 1 else z3.And(fs)


def _or(fs: list) -> z3.BoolRef:
    """Disjunction without trivial ``false`` parts; plain ``false`` when empty."""
    if any(z3.is_true(f) for f in fs):
        return z3.BoolVal(True)
    fs = [f for f in fs if not z3.is_false(f)]
    return z3.BoolVal(False) if not fs else fs[0] if len(fs) == 1 else z3.Or(fs)


def _not(f: z3.BoolRef) -> z3.BoolRef:
    return z3.BoolVal(False) if z3.is_true(f) else z3.BoolVal(True) if z3.is_false(f) else z3.Not(f)


# --------------------------------------------------------------------------
# Wildcards -> regular expressions
# --------------------------------------------------------------------------

def wildcard_to_regex(pattern: str) -> z3.ReRef:
    """Translate an IAM wildcard pattern into a Z3 regular expression.

    In IAM, ``*`` matches any sequence of characters (including none, and
    including ``/`` and ``:``) and ``?`` matches exactly one character. Every
    other character is literal.

    For example, ``arn:aws:s3:::reports/*`` becomes the literal text
    ``arn:aws:s3:::reports/`` followed by ``Star(AllChar)``.
    """
    if "${" in pattern:
        raise UnsupportedPolicyError(f"policy variables are not modelled: {pattern!r}")
    parts: list[z3.ReRef] = []
    literal = ""
    for ch in pattern:
        if ch in "*?":
            if literal:
                parts.append(z3.Re(literal))
                literal = ""
            parts.append(z3.Star(ANY_CHAR) if ch == "*" else ANY_CHAR)
        else:
            literal += ch
    if literal:
        parts.append(z3.Re(literal))
    if not parts:
        return z3.Re("")
    return parts[0] if len(parts) == 1 else z3.Concat(*parts)


def matches(value: z3.SeqRef, pattern: str) -> z3.BoolRef:
    """``value`` matches the IAM wildcard ``pattern``."""
    if pattern == "*":
        return z3.BoolVal(True)
    if "*" not in pattern and "?" not in pattern:
        return value == z3.StringVal(pattern)  # plain equality is cheaper than a regex
    return z3.InRe(value, wildcard_to_regex(pattern))


def _chars(spec: str) -> z3.ReRef:
    """A regex matching one character from ``spec`` (ranges written as 'a-z')."""
    alternatives, i = [], 0
    while i < len(spec):
        if i + 2 < len(spec) and spec[i + 1] == "-":
            alternatives.append(z3.Range(spec[i], spec[i + 2]))
            i += 3
        else:
            alternatives.append(z3.Re(spec[i]))
            i += 1
    return alternatives[0] if len(alternatives) == 1 else z3.Union(*alternatives)


# --------------------------------------------------------------------------
# The symbolic request
# --------------------------------------------------------------------------

# Context keys whose type is not "string". Key names are case-insensitive.
KEY_KINDS = {
    "aws:sourceip": "ip",
    "aws:vpcsourceip": "ip",
    "aws:securetransport": "bool",
    "aws:multifactorauthpresent": "bool",
    "aws:viaawsservice": "bool",
}
# Keys that are present in every request in our model.
ALWAYS_PRESENT = {"aws:principalarn", "aws:principalaccount", "aws:securetransport"}


@dataclass
class ContextKey:
    name: str             # as first written, e.g. "aws:PrincipalOrgID"
    kind: str             # "string" | "ip" | "bool"
    value: z3.ExprRef     # String, BitVec(32) or Bool
    present: z3.BoolRef   # is the key in the request context at all?


class SymbolicRequest:
    """An arbitrary request, described by solver variables.

    Besides the raw variables (``principal``, ``account``, ``action``,
    ``resource``) it offers small helper predicates for writing properties
    without having to know Z3's string API.
    """

    def __init__(self):
        self.principal = z3.String("principal")
        self.account = z3.String("principal_account")
        self.action = z3.String("action")
        self.resource = z3.String("resource")
        self._keys: dict[str, ContextKey] = {}

    # -- context keys -------------------------------------------------------
    def key(self, name: str, kind: str | None = None) -> ContextKey:
        """The symbolic context key ``name``, created on first use."""
        lname = name.lower()
        if lname not in self._keys:
            if lname == "aws:principalarn":
                ck = ContextKey(name, "string", self.principal, z3.BoolVal(True))
            elif lname == "aws:principalaccount":
                ck = ContextKey(name, "string", self.account, z3.BoolVal(True))
            else:
                k = KEY_KINDS.get(lname, kind or "string")
                var = {"string": z3.String, "ip": lambda n: z3.BitVec(n, 32), "bool": z3.Bool}[k]
                present = (z3.BoolVal(True) if lname in ALWAYS_PRESENT
                           else z3.Bool(f"has[{name}]"))
                ck = ContextKey(name, k, var(f"ctx[{name}]"), present)
            self._keys[lname] = ck
        ck = self._keys[lname]
        if kind is not None and kind != ck.kind:
            raise UnsupportedPolicyError(f"context key {name} is a {ck.kind} key, used as {kind}")
        return ck

    @property
    def keys(self) -> list[ContextKey]:
        return list(self._keys.values())

    # -- helper predicates for writing properties ---------------------------
    def action_is(self, *patterns: str) -> z3.BoolRef:
        """The action matches one of ``patterns`` (wildcards allowed, case-insensitive)."""
        require_filled(*patterns)
        return _or([matches(self.action, p.lower()) for p in patterns])

    def resource_matches(self, *patterns: str) -> z3.BoolRef:
        """The resource ARN matches one of ``patterns`` (wildcards allowed)."""
        require_filled(*patterns)
        return _or([matches(self.resource, p) for p in patterns])

    def principal_is(self, *arns: str) -> z3.BoolRef:
        require_filled(*arns)
        return _or([self.principal == z3.StringVal(a) for a in arns])

    def account_in(self, *accounts: str) -> z3.BoolRef:
        """The caller belongs to one of ``accounts``."""
        require_filled(*accounts)
        return _or([self.account == z3.StringVal(a) for a in accounts])

    def in_org(self, org_id: str) -> z3.BoolRef:
        """The caller belongs to AWS Organization ``org_id``."""
        k = self.key("aws:PrincipalOrgID")
        return z3.And(k.present, k.value == z3.StringVal(org_id))

    def source_ip_in(self, *cidrs: str) -> z3.BoolRef:
        """The request has a source IP inside one of ``cidrs``."""
        k = self.key("aws:SourceIp", "ip")
        return z3.And(k.present, _or([_ip_in(k.value, c) for c in cidrs]))

    def secure_transport(self) -> z3.BoolRef:
        """The request was sent over TLS (HTTPS)."""
        return self.key("aws:SecureTransport", "bool").value == True  # noqa: E712


def require_filled(*values) -> None:
    """Give a clear message when an exercise placeholder ``...`` was left in."""
    if any(v is ... for v in values):
        raise ValueError("replace the `...` placeholders with your own values first")


def _ip_in(ip: z3.BitVecRef, cidr: str) -> z3.BoolRef:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version != 4:
        raise UnsupportedPolicyError(f"only IPv4 is modelled: {cidr}")
    mask = int(net.netmask)
    return ip & mask == int(net.network_address)


# --------------------------------------------------------------------------
# Statements and policies -> formulas
# --------------------------------------------------------------------------

def _principal_match(p: Principal, req: SymbolicRequest) -> z3.BoolRef:
    """The caller matches a ``Principal`` element.

    ``"*"`` matches everyone; an account ID matches every principal in that
    account; an ARN matches that principal. Service principals (e.g.
    ``cloudtrail.amazonaws.com``) are outside our request model and never match.
    """
    return _or([z3.BoolVal(p.wildcard)]
               + [req.principal == z3.StringVal(a) for a in p.arns]
               + [req.account == z3.StringVal(a) for a in p.accounts])


def encode_condition(c: Condition, req: SymbolicRequest) -> z3.BoolRef:
    """Encode one (operator, key, values) condition.

    Semantics follow the IAM documentation:
      * several values for one key are OR-ed (for negated operators: none may match);
      * if the key is absent from the request, a positive operator is false and a
        negated operator is true;
      * ``...IfExists`` makes an absent key count as a match.
    """
    if c.operator in NULL_OPS:
        k = req.key(c.key)
        want_absent = c.values[0].lower() == "true"
        return _not(k.present) if want_absent else k.present

    kind = "ip" if c.operator in IP_OPS else "bool" if c.operator in BOOL_OPS else "string"
    k = req.key(c.key, kind)

    def one(v: str) -> z3.BoolRef:
        if kind == "ip":
            return _ip_in(k.value, v)
        if kind == "bool":
            return k.value == z3.BoolVal(v.lower() == "true")
        if c.operator in ("StringLike", "StringNotLike") or c.operator in ARN_OPS:
            return matches(k.value, v)  # ArnEquals behaves like ArnLike in IAM
        return k.value == z3.StringVal(v)

    any_match = _or([one(v) for v in c.values])
    if c.operator in NEGATED_OPS:
        return _or([_not(k.present), _not(any_match)])
    if c.if_exists:
        return _or([_not(k.present), any_match])
    return _and([k.present, any_match])


def encode_statement(s: Statement, req: SymbolicRequest) -> z3.BoolRef:
    """The statement applies to the request (its effect is handled by the caller)."""
    if s.actions is not None:
        action = _or([matches(req.action, a.lower()) for a in s.actions])
    else:
        action = _not(_or([matches(req.action, a.lower()) for a in s.not_actions]))

    if s.resources is not None:
        resource = _or([matches(req.resource, r) for r in s.resources])
    else:
        resource = _not(_or([matches(req.resource, r) for r in s.not_resources]))

    principal = z3.BoolVal(True)  # identity policies have no Principal element
    if s.principal is not None:
        principal = _principal_match(s.principal, req)
    elif s.not_principal is not None:
        principal = _not(_principal_match(s.not_principal, req))

    conditions = [encode_condition(c, req) for c in s.conditions]
    return _and([principal, action, resource, *conditions])


@dataclass
class PolicyFormulas:
    allow: z3.BoolRef  # some Allow statement applies
    deny: z3.BoolRef   # some Deny statement applies

    @property
    def allows(self) -> z3.BoolRef:
        """IAM's rule for one policy: some Allow applies and no Deny applies."""
        return _and([self.allow, _not(self.deny)])


def encode_policy(policy: Policy, req: SymbolicRequest) -> PolicyFormulas:
    allow = [encode_statement(s, req) for s in policy.statements if s.effect == "Allow"]
    deny = [encode_statement(s, req) for s in policy.statements if s.effect == "Deny"]
    return PolicyFormulas(_or(allow), _or(deny))


# --------------------------------------------------------------------------
# The domain: which requests exist at all
# --------------------------------------------------------------------------

READABLE = "a-zA-Z0-9._:/@-"



def domain_constraints(req: SymbolicRequest, closed_actions: bool = True) -> z3.BoolRef:
    """Well-formedness assumptions about requests.

    These restrict the solver to requests that look like real AWS requests, so
    counterexamples are readable. They are also *assumptions*: anything proved
    is proved only for requests satisfying them.
    """
    # Real IAM names may also contain +=,.@; they are left out to keep counterexamples readable.
    digit, name = _chars("0-9"), z3.Plus(_chars("A-Za-z0-9_-"))
    account_ok = z3.InRe(req.account, z3.Loop(digit, 12, 12))
    tail = z3.Union(z3.Re("root"), z3.Concat(z3.Re("user/"), name), z3.Concat(z3.Re("role/"), name))
    tail_var = z3.String("principal_tail")
    principal_ok = z3.And(
        req.principal == z3.Concat(z3.StringVal("arn:aws:iam::"), req.account,
                                   z3.StringVal(":"), tail_var),
        z3.InRe(tail_var, tail))

    resource_chars = z3.Plus(_chars("A-Za-z0-9!_./:-"))
    if closed_actions:
        # Each action acts on one kind of resource: S3 object actions on
        # arn:aws:s3:::bucket/key, S3 bucket actions on arn:aws:s3:::bucket, and
        # other actions on ARNs of their own service (sts:AssumeRole on IAM roles).
        bucket = z3.Plus(_chars("a-z0-9.-"))
        groups: dict[str, tuple[list[str], z3.ReRef]] = {
            "s3-object": ([], z3.Concat(z3.Re("arn:aws:s3:::"), bucket, z3.Re("/"), resource_chars)),
            "s3-bucket": ([], z3.Concat(z3.Re("arn:aws:s3:::"), bucket)),
        }
        for svc, names in CATALOGUE.items():
            for n in names:
                if svc == "s3":
                    group = "s3-object" if n in S3_OBJECT_ACTIONS else "s3-bucket"
                else:
                    group = "iam" if svc == "sts" else svc
                    groups.setdefault(group, ([], z3.Concat(z3.Re(f"arn:aws:{group}:"), resource_chars)))
                groups[group][0].append(f"{svc}:{n}".lower())
        action_ok = _or([z3.And(_or([req.action == z3.StringVal(a) for a in acts]),
                                z3.InRe(req.resource, shape))
                         for acts, shape in groups.values()])
        resource_ok = z3.BoolVal(True)  # implied by the per-group resource shapes
    else:
        action_ok = z3.InRe(req.action, z3.Concat(z3.Plus(_chars("a-z0-9-")), z3.Re(":"),
                                                  z3.Plus(_chars("a-z0-9"))))
        # arn:aws:<service>:<region>:<account>:<resource>
        resource_ok = z3.InRe(req.resource, z3.Concat(
            z3.Re("arn:aws:"), z3.Plus(_chars("a-z0-9-")), z3.Re(":"),
            z3.Star(_chars("a-z0-9-")), z3.Re(":"),
            z3.Union(z3.Re(""), z3.Loop(digit, 12, 12)), z3.Re(":"), resource_chars))

    keys_ok = [z3.InRe(k.value, z3.Star(_chars(READABLE)))
               for k in req.keys if k.kind == "string" and k.value.decl().name().startswith("ctx[")]
    return _and([account_ok, principal_ok, action_ok, resource_ok, *keys_ok])
