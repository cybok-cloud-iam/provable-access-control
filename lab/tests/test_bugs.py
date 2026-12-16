"""The solver bugs used in Exercise 4 reproduce exactly as documented."""

from pathlib import Path

import pytest

from iamlogic import zoo
from iamlogic.backends import solve_smtlib_cvc5, solve_smtlib_z3

needs = lambda *s: pytest.mark.skipif(not set(s) <= set(zoo.installed()),  # noqa: E731
                                      reason="run tools/install_old_solvers.sh")


@pytest.mark.parametrize("file,expected", [("z3_4794.smt2", "sat"), ("z3_10492.smt2", "unsat"),
                                           ("cvc5_9784.smt2", "sat")])
def test_current_solvers_are_correct(file, expected):
    text = Path(zoo.BUGS, file).read_text()
    assert solve_smtlib_z3(text).status == expected
    assert solve_smtlib_cvc5(text).status == expected


@needs("z3-4.8.9", "z3-4.8.10")
def test_z3_4794_wrong_unsat():
    assert zoo.run("z3-4.8.9", "z3_4794.smt2") == "unsat"
    assert zoo.run("z3-4.8.10", "z3_4794.smt2").startswith("sat")
    assert zoo.run("z3-4.8.9", "z3_4794_witness.smt2") == "sat"


@needs("z3-5.0.0", "z3-5.1.0")
def test_z3_10492_wrong_sat():
    out = zoo.run("z3-5.0.0", "z3_10492.smt2")
    assert out.startswith("sat") and "invalid model" in out
    assert zoo.run("z3-5.1.0", "z3_10492.smt2") == "unsat"
    assert zoo.run("z3-5.0.0", "z3_10492_model_check.smt2") == "unsat"


@needs("cvc5-1.0.5", "cvc5-1.0.7")
def test_cvc5_9784_wrong_unsat():
    assert zoo.run("cvc5-1.0.5", "cvc5_9784_api.py").startswith("unsat")
    assert zoo.run("cvc5-1.0.7", "cvc5_9784_api.py").startswith("sat")
