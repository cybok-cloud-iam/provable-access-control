; cvc5 issue #9784 "Bad rewrite involving regular expressions" (May 2023)
; https://github.com/cvc5/cvc5/issues/9784   fixed by PR #9785 (cvc5 1.0.7)
;
; ((_ re.^ 0) re.all), zero repetitions, matches only the empty string, so
; any non-empty c is a solution. A rewrite rule turned ((_ re.loop l u) (re.* x))
; into (re.* x) whenever l <= u, wrong for l = u = 0. cvc5 1.0.5 answers UNSAT.
(set-logic QF_S)
(declare-const c String)
(assert (not (str.in_re c ((_ re.^ 0) re.all))))
(check-sat)
