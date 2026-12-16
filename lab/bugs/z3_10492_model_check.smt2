; Plug z3 5.0.0's own model (y = "", i = 1) back into z3_10492.smt2.
; Even z3 5.0.0 answers UNSAT: the model it returned is invalid.
(declare-fun y () String)
(declare-fun i () Int)
(assert (= y ""))
(assert (= i 1))
(assert (= (str.at y i) ""))
(assert (str.in_re "z" (re.* (str.to_re (str.at y i)))))
(check-sat)
