"""cvc5 issue #9784 built through the API (cvc5 1.0.x wheels have no SMT-LIB parser).

Equivalent to cvc5_9784.smt2:
    (declare-const c String) (assert (not (str.in_re c ((_ re.^ 0) re.all)))) (check-sat)
"""
import cvc5
from cvc5 import Kind

s = cvc5.Solver()
s.setLogic("QF_S")
s.setOption("produce-models", "true")
c = s.mkConst(s.getStringSort(), "c")
zero_repetitions = s.mkTerm(s.mkOp(Kind.REGEXP_REPEAT, 0), s.mkRegexpAll())
s.assertFormula(s.mkTerm(Kind.NOT, s.mkTerm(Kind.STRING_IN_REGEXP, c, zero_repetitions)))
r = s.checkSat()
print(r, f"c = {s.getValue(c)}" if r.isSat() else "")
