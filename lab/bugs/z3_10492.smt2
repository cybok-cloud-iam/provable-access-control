; Z3 issue #10492 "[Solution Soundness Bug] Incorrect SAT involving str.at and regex star" (Aug 2026)
; https://github.com/Z3Prover/z3/issues/10492   fixed by PR #10495 (z3 5.1.0)
;
; If (str.at y i) = "" then (re.* (str.to_re "")) matches only "", so "z" cannot
; match: the formula is UNSAT. z3-solver 5.0.0.0 answers SAT with the model
; y = "", i = 1, which does not satisfy the formula.
(set-logic QF_SLIA)
(declare-fun y () String)
(declare-fun i () Int)
(assert (= (str.at y i) ""))
(assert (str.in_re "z" (re.* (str.to_re (str.at y i)))))
(check-sat)
