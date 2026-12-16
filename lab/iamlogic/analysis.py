"""Asking the solver questions about policies.

Two kinds of question, both answered by one satisfiability check:

* ``find(F)``:  is there a request satisfying F?   sat -> here is one (a *witness*)
* ``prove(P)``: does P hold for every request?     we ask "is there a request
  violating P?", i.e. ``find(Not(P))``. unsat -> P is PROVED; sat -> the model is a
  COUNTEREXAMPLE.

Every check also includes the domain constraints (what a well-formed request
looks like); see ``encoder.domain_constraints``.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

import z3

from .actions import CANONICAL
from .backends import Answer, solve, to_smtlib
from .encoder import SymbolicRequest, domain_constraints, encode_policy, require_filled
from .policy import Policy


@dataclass
class Request:
    """A concrete request, e.g. one a tester would write by hand.

    ``context`` maps condition keys to values: strings, IPv4 addresses as
    strings, or booleans; ``None`` means "absent". Keys not listed are absent
    (except ``aws:SecureTransport``, which defaults to true).
    """

    principal: str
    action: str
    resource: str
    context: dict[str, str | bool | None] = field(default_factory=dict)

    def __post_init__(self):
        require_filled(self.principal, self.action, self.resource)

    @property
    def account(self) -> str:
        return self.principal.split(":")[4]

    def __str__(self) -> str:
        rows = [("principal", self.principal), ("action", self.action),
                ("resource", self.resource)]
        rows += [(k, "(absent)" if v is None else str(v)) for k, v in self.context.items()]
        return "\n".join(f"  {k:<22} {v}" for k, v in rows)


@dataclass
class Result:
    question: str          # "prove" or "find"
    status: str            # solver answer: "sat" | "unsat" | "unknown"
    request: Request | None
    seconds: float
    solver: str
    description: str = ""

    @property
    def proved(self) -> bool:
        return self.question == "prove" and self.status == "unsat"

    @property
    def found(self) -> bool:
        return self.status == "sat"

    def __bool__(self) -> bool:
        return self.proved if self.question == "prove" else self.found

    def __repr__(self) -> str:
        head = f"[{self.description}] " if self.description else ""
        t = f"({self.solver}: {self.status}, {self.seconds * 1000:.0f} ms)"
        if self.status == "unknown":
            return f"{head}UNKNOWN -- the solver gave up {t}. Nothing has been proved."
        if self.question == "prove":
            if self.status == "unsat":
                return f"{head}PROVED: no request in the model violates the claim {t}"
            return f"{head}COUNTEREXAMPLE -- this request violates the claim {t}\n{self.request}"
        if self.status == "sat":
            return f"{head}FOUND a matching request {t}\n{self.request}"
        return f"{head}NONE: no request in the model matches {t}"


class Analyzer:
    """Encode policies over one symbolic request and query a solver.

    ``solver``: "cvc5" (default) or "z3"; see ``iamlogic.backends``.
    ``closed_actions``: assume every action is in the catalogue in
    ``iamlogic.actions`` (readable counterexamples; see Exercise 4).
    """

    def __init__(self, solver: str = "cvc5", closed_actions: bool = True,
                 timeout_ms: int = 30_000):
        self.req = SymbolicRequest()
        self.solver = solver
        self.closed_actions = closed_actions
        self.timeout_ms = timeout_ms

    # -- encoding -----------------------------------------------------------
    def allows(self, target: Policy) -> z3.BoolRef:
        """Formula: the request is allowed by ``target``."""
        return encode_policy(target, self.req).allows

    def domain(self) -> z3.BoolRef:
        return domain_constraints(self.req, self.closed_actions)

    # -- questions ----------------------------------------------------------
    def find(self, formula: z3.BoolRef, description: str = "") -> Result:
        """Look for a request satisfying ``formula``."""
        return self._result("find", self._solve(formula), description)

    def prove(self, claim: z3.BoolRef, description: str = "") -> Result:
        """Prove ``claim`` holds for all requests, or return a counterexample."""
        return self._result("prove", self._solve(z3.Not(claim)), description)

    def prove_allowed_only_if(self, target: Policy, condition: z3.BoolRef, description: str = "") -> Result:
        """Prove: every request allowed by ``target`` satisfies ``condition``."""
        return self.prove(z3.Implies(self.allows(target), condition), description)

    def find_all(self, formula: z3.BoolRef, limit: int = 10,
                 distinct: tuple[str, ...] = ("action",)) -> list[Request]:
        """Enumerate up to ``limit`` requests satisfying ``formula``.

        After each solution we add a *blocking clause* ruling out that
        combination of the ``distinct`` fields (any of "principal", "account",
        "action", "resource"), then ask again.
        """
        found, blocked = [], []
        for _ in range(limit):
            answer = self._solve(z3.And(formula, *blocked))
            if answer.status != "sat":
                break
            found.append(self._decode(answer.values))
            same = [getattr(self.req, f) == z3.StringVal(answer.values.get(
                getattr(self.req, f).decl().name(), "")) for f in distinct]
            blocked.append(z3.Not(z3.And(*same)))
        return found

    def compare(self, old: Policy, new: Policy, limit: int = 10,
                distinct: tuple[str, ...] = ("action",)) -> list[Request]:
        """Requests allowed by ``new`` but not by ``old`` (empty: new is no more permissive)."""
        return self.find_all(z3.And(self.allows(new), z3.Not(self.allows(old))), limit, distinct)

    def equivalent(self, a: Policy, b: Policy, description: str = "") -> Result:
        """Prove ``a`` and ``b`` allow exactly the same requests."""
        return self.prove(self.allows(a) == self.allows(b), description)

    def check(self, target: Policy, request: Request) -> bool:
        """Is this one concrete request allowed? (This is *testing*, not proving.)"""
        allowed = self.allows(target)  # encode first so the policy's context keys exist
        fix = self._fix(request)
        if self._solve(fix).status != "sat":
            raise ValueError(f"request is outside the model's domain:\n{request}")
        return self._solve(z3.And(fix, allowed)).status == "sat"

    # -- looking under the hood ---------------------------------------------
    def smtlib(self, formula: z3.BoolRef) -> str:
        """The SMT-LIB script the solver actually receives for ``find(formula)``."""
        return to_smtlib([formula, self.domain()])

    # -- internals ----------------------------------------------------------
    def _solve(self, formula: z3.BoolRef) -> Answer:
        # The domain is built after the formula, so every context key is registered.
        return solve([formula, self.domain()], self.solver, self.timeout_ms)

    def _result(self, question: str, a: Answer, description: str) -> Result:
        request = self._decode(a.values) if a.status == "sat" else None
        return Result(question, a.status, request, a.seconds, a.solver, description)

    def _fix(self, request: Request) -> z3.BoolRef:
        r = self.req
        eqs = [r.principal == z3.StringVal(request.principal),
               r.account == z3.StringVal(request.account),
               r.action == z3.StringVal(request.action.lower()),
               r.resource == z3.StringVal(request.resource)]
        given = {k.lower(): v for k, v in request.context.items()}
        given.setdefault("aws:securetransport", True)
        for k in r.keys:  # only keys some policy or claim mentions matter
            lname = k.name.lower()
            if lname in ("aws:principalarn", "aws:principalaccount"):
                continue
            if given.get(lname) is None:
                eqs.append(z3.Not(k.present))
                continue
            v = given[lname]
            eqs.append(k.present)
            if k.kind == "ip":
                eqs.append(k.value == int(ipaddress.IPv4Address(v)))
            elif k.kind == "bool":
                eqs.append(k.value == z3.BoolVal(v if isinstance(v, bool) else v.lower() == "true"))
            else:
                eqs.append(k.value == z3.StringVal(v))
        return z3.And(*eqs)

    def _decode(self, values: dict[str, object]) -> Request:
        r = self.req

        def val(expr, default):
            return values.get(expr.decl().name(), default)

        action = val(r.action, "")
        context: dict[str, str | bool | None] = {}
        for k in r.keys:
            lname = k.name.lower()
            if lname in ("aws:principalarn", "aws:principalaccount"):
                continue
            present = True if z3.is_true(k.present) else val(k.present, False)
            if not present:
                context[k.name] = None
            elif k.kind == "ip":
                context[k.name] = str(ipaddress.IPv4Address(val(k.value, 0)))
            elif k.kind == "bool":
                context[k.name] = val(k.value, False)
            else:
                context[k.name] = val(k.value, "")
        return Request(val(r.principal, ""), CANONICAL.get(action, action),
                       val(r.resource, ""), context)
