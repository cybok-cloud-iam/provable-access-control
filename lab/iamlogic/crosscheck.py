"""Running the same SMT-LIB query through several solvers.

Zelkova runs a portfolio of solvers. Besides speed, a portfolio gives a cheap
sanity check: if two independent solvers disagree on sat/unsat, at least one of
them is wrong, and no "proof" from either can be trusted until the
disagreement is understood.
"""

from __future__ import annotations

from .backends import Answer, solve_smtlib_cvc5, solve_smtlib_z3


def cross_check(smt2: str, timeout_ms: int = 30_000) -> dict[str, Answer]:
    """Answer of each solver for an SMT-LIB script (e.g. from ``Analyzer.smtlib``)."""
    answers = {"cvc5": solve_smtlib_cvc5(smt2, timeout_ms), "z3": solve_smtlib_z3(smt2, timeout_ms)}
    for name, a in answers.items():
        print(f"  {name:<5} {a.status:<8} {a.seconds * 1000:8.0f} ms")
    statuses = {a.status for a in answers.values()} - {"unknown"}
    if len(statuses) > 1:
        print("  !! The solvers DISAGREE -- at least one of them is wrong.")
    return answers
