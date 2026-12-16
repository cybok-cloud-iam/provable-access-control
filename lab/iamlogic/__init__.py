"""iamlogic: a small, readable Zelkova-style IAM policy analyser for teaching.

Typical use::

    from iamlogic import Analyzer, load_policy
    az = Analyzer()
    policy = load_policy("analyst_reports")
    r = az.req
    az.prove_allowed_only_if(policy, r.action_is("s3:GetObject"))
"""

from z3 import And, Implies, Not, Or  # re-exported so students need one import

from .analysis import Analyzer, Request, Result
from .crosscheck import cross_check
from .encoder import SymbolicRequest, encode_policy, matches, wildcard_to_regex
from .policy import Policy, UnsupportedPolicyError, load_policy, parse_policy

__all__ = [
    "Analyzer", "And", "Implies", "Not", "Or", "Policy", "Request", "Result",
    "SymbolicRequest", "UnsupportedPolicyError", "cross_check", "encode_policy", "load_policy",
    "matches", "parse_policy", "wildcard_to_regex",
]
