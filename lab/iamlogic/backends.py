"""Solver back-ends.

Formulas are *built* with Z3's Python API (it is convenient to write), but they
can be *solved* by different solvers. The common language between them is
SMT-LIB: we print the query once and hand the same text to each solver.

On the string and regex queries this lab produces, Z3 and cvc5 can differ in speed
by orders of magnitude, and which one is faster depends on the query. AWS Zelkova
runs a portfolio of solvers and takes the first answer for the same reason. Having
more than one solver also lets us cross-check answers (Exercise 4).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

import z3

BACKENDS = ("cvc5", "z3")


@dataclass
class Answer:
    solver: str
    status: str                       # "sat" | "unsat" | "unknown"
    values: dict[str, object] = field(default_factory=dict)  # model, keyed by variable name
    seconds: float = 0.0


def to_smtlib(assertions: list[z3.BoolRef]) -> str:
    s = z3.Solver()
    s.add(*assertions)
    return s.to_smt2()


def solve(assertions: list[z3.BoolRef], solver: str = "cvc5", timeout_ms: int = 30_000) -> Answer:
    if solver == "z3":
        return _solve_z3(assertions, timeout_ms)
    if solver == "cvc5":
        return solve_smtlib_cvc5(to_smtlib(assertions), timeout_ms)
    raise ValueError(f"unknown solver {solver!r}; choose from {BACKENDS}")


# -- Z3 ---------------------------------------------------------------------

def _solve_z3(assertions, timeout_ms) -> Answer:
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    s.add(*assertions)
    start = time.perf_counter()
    status = str(s.check())
    seconds = time.perf_counter() - start
    values = {}
    if status == "sat":
        m = s.model()
        for d in m.decls():
            values[d.name()] = _z3_value(m[d])
    return Answer("z3", status, values, seconds)


def _z3_value(v):
    if z3.is_string_value(v):
        return v.as_string()
    if z3.is_bv_value(v):
        return v.as_long()
    if z3.is_true(v) or z3.is_false(v):
        return z3.is_true(v)
    return str(v)


def solve_smtlib_z3(smt2: str, timeout_ms: int = 30_000) -> Answer:
    s = z3.Solver()
    s.from_string(smt2)
    return _solve_z3(s.assertions(), timeout_ms)


# -- cvc5 -------------------------------------------------------------------

def solve_smtlib_cvc5(smt2: str, timeout_ms: int = 30_000) -> Answer:
    import cvc5

    tm = cvc5.TermManager()
    slv = cvc5.Solver(tm)
    slv.setOption("produce-models", "true")
    slv.setOption("tlimit-per", str(timeout_ms))
    sm = cvc5.SymbolManager(tm)
    parser = cvc5.InputParser(slv, sm)
    parser.setIncrementalStringInput(cvc5.InputLanguage.SMT_LIB_2_6, "query")
    if "(set-logic" not in smt2:
        smt2 = "(set-logic ALL)\n" + smt2
    # We issue check-sat ourselves so we can time it and read the model.
    parser.appendIncrementalStringInput(smt2.replace("(check-sat)", ""))
    while True:
        cmd = parser.nextCommand()
        if cmd.isNull():
            break
        cmd.invoke(slv, sm)
    start = time.perf_counter()
    result = slv.checkSat()
    seconds = time.perf_counter() - start
    status = "sat" if result.isSat() else "unsat" if result.isUnsat() else "unknown"
    values = {}
    if status == "sat":
        for term in sm.getDeclaredTerms():
            values[term.getSymbol().strip("|")] = _cvc5_value(slv.getValue(term))
    return Answer("cvc5", status, values, seconds)


def _cvc5_value(t):
    if t.isStringValue():
        return t.getStringValue()
    if t.isBitVectorValue():
        return int(t.getBitVectorValue(10))
    if t.isBooleanValue():
        return t.getBooleanValue()
    return str(t)
