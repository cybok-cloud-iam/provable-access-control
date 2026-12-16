"""A direct, solver-free evaluator for one concrete request.

This is a second, independent implementation of the same IAM semantics as
``encoder.py``, written in the most obvious way possible (Python's ``re``
module, plain ``if`` statements). Comparing the two on many requests
(*differential testing*) is how we gain confidence that the SMT encoding means
what we think it means (Exercise 4).
"""

from __future__ import annotations

import ipaddress
import re

from .policy import (ARN_OPS, BOOL_OPS, IP_OPS, NEGATED_OPS, NULL_OPS, Condition, Policy,
                     Principal, Statement)


def wildcard_match(pattern: str, value: str, ignore_case: bool = False) -> bool:
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, value, re.DOTALL | (re.IGNORECASE if ignore_case else 0)) is not None


def _context(request) -> dict:
    ctx = {k.lower(): v for k, v in request.context.items() if v is not None}
    ctx.setdefault("aws:securetransport", True)
    ctx["aws:principalarn"] = request.principal
    ctx["aws:principalaccount"] = request.account
    return ctx


def _condition_holds(c: Condition, ctx: dict) -> bool:
    key = c.key.lower()
    if c.operator in NULL_OPS:
        return (key not in ctx) == (c.values[0].lower() == "true")
    if key not in ctx:
        return c.operator in NEGATED_OPS or c.if_exists
    actual = ctx[key]
    if c.operator in IP_OPS:
        matched = any(ipaddress.IPv4Address(actual) in ipaddress.ip_network(v, strict=False)
                      for v in c.values)
    elif c.operator in BOOL_OPS:
        matched = any(bool(actual) == (v.lower() == "true") for v in c.values)
    elif c.operator in ("StringLike", "StringNotLike") or c.operator in ARN_OPS:
        matched = any(wildcard_match(v, actual) for v in c.values)
    else:
        matched = actual in c.values
    return not matched if c.operator in NEGATED_OPS else matched


def _principal_matches(p: Principal, request) -> bool:
    return p.wildcard or request.principal in p.arns or request.account in p.accounts


def _statement_applies(s: Statement, request, ctx) -> bool:
    action = request.action
    if s.actions is not None:
        if not any(wildcard_match(a, action, ignore_case=True) for a in s.actions):
            return False
    elif any(wildcard_match(a, action, ignore_case=True) for a in s.not_actions):
        return False
    if s.resources is not None:
        if not any(wildcard_match(p, request.resource) for p in s.resources):
            return False
    elif any(wildcard_match(p, request.resource) for p in s.not_resources):
        return False
    if s.principal is not None and not _principal_matches(s.principal, request):
        return False
    if s.not_principal is not None and _principal_matches(s.not_principal, request):
        return False
    return all(_condition_holds(c, ctx) for c in s.conditions)


def evaluate(policy: Policy, request) -> bool:
    """Is ``request`` (an ``analysis.Request``) allowed by ``policy``?"""
    ctx = _context(request)
    applies = [s for s in policy.statements if _statement_applies(s, request, ctx)]
    return any(s.effect == "Allow" for s in applies) and not any(s.effect == "Deny" for s in applies)
