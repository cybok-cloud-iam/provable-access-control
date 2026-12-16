"""An analyser with one deliberate mistake in its encoding (Exercise 4, Part B).

Try Part B before reading this file: finding the mistake is the exercise.

``BuggyAnalyzer`` behaves exactly like ``Analyzer``, except that while it
translates a *policy* into a formula, IAM wildcards are translated by
``_buggy_wildcard_to_regex`` instead of ``encoder.wildcard_to_regex``.
Properties written with ``r.resource_matches(...)`` are still translated
correctly, so the mistake only affects what the analyser thinks the policy
allows.
"""

from __future__ import annotations

import z3

from . import encoder
from .analysis import Analyzer
from .policy import Policy, UnsupportedPolicyError

# BUG: `*` stops at "/" (like a file-name glob in a shell). In IAM it does not.
_NOT_SLASH = z3.Intersect(encoder.ANY_CHAR, z3.Complement(z3.Re("/")))


def _buggy_wildcard_to_regex(pattern: str) -> z3.ReRef:
    if "${" in pattern:
        raise UnsupportedPolicyError(f"policy variables are not modelled: {pattern!r}")
    parts: list[z3.ReRef] = []
    literal = ""
    for ch in pattern:
        if ch in "*?":
            if literal:
                parts.append(z3.Re(literal))
                literal = ""
            parts.append(z3.Star(_NOT_SLASH) if ch == "*" else encoder.ANY_CHAR)
        else:
            literal += ch
    if literal:
        parts.append(z3.Re(literal))
    if not parts:
        return z3.Re("")
    return parts[0] if len(parts) == 1 else z3.Concat(*parts)


class BuggyAnalyzer(Analyzer):
    """Like ``Analyzer``, but with one mistake in how policies are encoded."""

    def allows(self, target: Policy) -> z3.BoolRef:
        correct = encoder.wildcard_to_regex
        encoder.wildcard_to_regex = _buggy_wildcard_to_regex
        try:
            return super().allows(target)
        finally:
            encoder.wildcard_to_regex = correct
