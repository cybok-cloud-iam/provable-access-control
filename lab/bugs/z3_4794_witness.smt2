; The same formula as z3_4794.smt2 with a concrete witness plugged in.
; Even z3 4.8.9 answers SAT here, contradicting its own UNSAT above.
(declare-fun str12 () String)
(declare-fun str13 () String)
(assert (= str12 "A"))
(assert (= str13 ""))
(assert (str.in_re str13 (re.inter (re.union (str.to_re "hcoyHvwKX") (str.to_re str13) (str.to_re str12))
                                   (re.* (str.to_re "")))))
(check-sat)
