; Z3 issue #4794 "Refutational soundness bug on QF_S formula" (Nov 2020)
; https://github.com/Z3Prover/z3/issues/4794   fixed in commit 12198d13ac (z3 4.8.10)
;
; The formula is trivially satisfiable: take str13 = "". The empty string is in
; the union (via str.to_re str13) and in (re.* (str.to_re "")).
; z3-solver 4.8.9.0 answers UNSAT, a wrong "no solution exists".
(declare-fun str12 () String)
(declare-fun str13 () String)
(assert (str.in_re str13 (re.inter (re.union (str.to_re "hcoyHvwKX") (str.to_re str13) (str.to_re str12))
                                   (re.* (str.to_re "")))))
(check-sat)
