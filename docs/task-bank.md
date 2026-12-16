<img src="../lab/assets/cybok-logo.png" alt="CyBOK logo" width="320">

# Task bank: policy-reasoning exercises

| | |
|---|---|
| **Project** | Automated Reasoning for Cloud IAM: Teaching Provable Access Control with SMT Solvers |
| **Resource** | Task bank: four policy-reasoning exercises on AWS IAM configurations |
| **Contents** | suggested session plan; overview of the exercises; one card per exercise (scenario, student activities, learning outcomes); topics covered in the lecture; curriculum mapping |
| **Audience** | undergraduate and MSc students who know Python; no background in logic is assumed |
| **Companion materials** | the hands-on lab (`lab/`), lecture slides (`slides/`) |

Resource developed through funding provided to the Cyber Security Body of Knowledge, 2026.

CyBOK © Crown Copyright, The National Cyber Security Centre 2026. This information is licensed under the Open Government Licence v3.0. To view this licence, visit <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

When you use this information under the Open Government Licence, you should include the following attribution: CyBOK Wiki: feasibility study Documentation © Crown Copyright, The National Cyber Security Centre 2026, licensed under the Open Government Licence <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

---

The four exercises use AWS IAM policies of the kind found in practice. The expected answer
to every question is pinned by an automated test
(`lab/tests/test_scenarios.py`). The exercises run in the lab described in `lab/README.md`.

## Suggested use in a single session (≈ 3 hours)

The materials suit both undergraduate and MSc students.

| Block | Content |
|---|---|
| Lecture (50 min) | IAM recap → policies as logic → SAT/UNSAT, proofs and counterexamples → Zelkova in practice → when a proof can be trusted |
| Lab (≈ 2 h) | Ex 1, Ex 2, Ex 3 (≈ 95 min) |
| After the session | Ex 4 (≈ 35 min), as homework or in a second lab session |

The exercises build on each other: Ex 1 is a warm-up on a policy with no flaw, about how a
policy becomes a formula and what the solver's answers mean; Ex 2 is a full review of a
flawed policy, contrasting testing with proving; Ex 3 applies the same tools to wildcards
in a bucket policy; Ex 4 asks when the answers can be trusted. If time is short in the lab,
Ex 2 Part E and Ex 3 Part D (both "under the hood") can be left for reading after the
session.

Students work through the `iamlogic` helpers: load a policy, state a property
(`r.action_is(...)`, `r.resource_matches(...)`, `r.account_in(...)`), and read the
solver's answer. They see the underlying SMT formulas and SMT-LIB but do not have to write Z3
code. Every coding task gives a skeleton in which students fill in the `...` placeholders.

## Overview

| # | Title | Time | IAM concept | Logic / SMT concept | Planted flaw | Outcome |
|---|---|---|---|---|---|---|
| 1 | Policies as formulas | 20 min | S3, ARNs, requests, identity policies, Allow/Deny | symbolic variables; a policy as a formula; SAT with a model, UNSAT | none (warm-up) | formula evaluated by hand; FOUND / NONE queries; no request reaches a draft or uploads |
| 2 | Testing versus proving | 40 min | concrete requests, action wildcards | proving = UNSAT of the negation; counterexamples; enumeration with blocking clauses | `s3:*Object` meant as "read objects" | 5/5 tests pass but the proof fails (4 write actions); fix PROVED; analysts can still read |
| 3 | Wildcards, strings and regular expressions | 35 min | bucket policy, `Principal`, accounts, `*` and `?` | theory of strings and regex | `public*` instead of `public/*`; `2026-??` matches letters | `public-backup/db.sql` world-readable; `.sql`/`secret` keys exposed; one-character fix PROVED |
| 4 | When can we trust a proof? | 35 min | deny-lists vs allow-lists | model / encoding / solver soundness; differential testing; portfolios; `unknown` | deny-list proof valid only in a closed world; an analyser with an encoding bug; real solver bugs | closed-world PROVED, open-world counterexample; the buggy analyser misses the backup leak and disagrees with the plain evaluator; Z3 #4794, Z3 #10492 and cvc5 #9784 reproduce; Z3 gives `unknown` where cvc5 answers |

## Exercise cards

### Ex 1: Policies as formulas
- **Scenario.** Every employee may read the staff handbook in `acme-handbook`, except the
  drafts under `drafts/` (an `Allow` plus a `Deny`). The policy works as intended; the
  exercise has no trick.
- **Students** read the policy, print its formula (`And(<Allow part>, Not(<Deny part>))`)
  and evaluate it by hand for two requests, then use `find` to ask the solver: any allowed
  request? anything on a draft (NONE)? an allowed upload (NONE, and why, with no Deny for
  it: the implicit deny)? an allowed download? There
  is no testing in Ex 1; testing versus proving is the subject of Ex 2.
- **Learning outcomes.** Read an IAM policy; explain a policy as a formula over a symbolic
  request; explain SAT (with a model) and UNSAT; explain the implicit deny.

### Ex 2: Testing versus proving
- **Scenario.** Analysts need read-only access to `acme-reports`; an engineer submits a policy
  that allows `s3:ListBucket` and `s3:*Object`. Students are the reviewers.
- **Students** run the engineer's five tests (all pass) and add one of their own, then prove "allowed ⇒ action ∈ {GetObject, ListBucket}", read the counterexample,
  list all leaks with blocking clauses, fix the policy and re-prove it, and check that
  analysts can still read the reports and list the bucket (a fix that drops `s3:ListBucket`
  still passes the proof). A short Part E shows the SMT-LIB the solver actually receives.
- **Learning outcomes.** Distinguish testing from proving; explain proving as UNSAT of the
  negation and a counterexample as a model; pair a safety proof with a "still works" check.

### Ex 3: Wildcards, strings and regular expressions
- **Scenario.** A public website bucket with a partner log share.
- **Students** prove the intended exposure, find the `public*` leak, then use the solver to
  search for exposed `.sql` / `secret` objects and partner access outside monthly folders.
  After the one-character fix the proof succeeds, but only because the property reuses the
  loose `2026-??` pattern; a stricter property with the twelve months still fails.
- **Learning outcomes.** Explain how IAM wildcards map to regular expressions; formulate
  search queries over all strings; check that a proved property says what was meant.

### Ex 4: When can we trust a proof?
Most code is given; students run it, read the results and answer questions.
- **Part A (model).** A deny-list policy is PROVED read-only over a closed action catalogue,
  but fails when unknown or future actions are allowed.
- **Part B (encoding).** `BuggyAnalyzer` translates `*` as if it stopped at `/` (like a shell
  glob). It answers NONE to "can anyone outside Acme read `public-backup/`?". Comparing it
  with the plain-Python evaluator on six requests exposes the disagreement; students find the
  rule it gets wrong. Students then consider what differential testing cannot catch.
- **Part C (solver).** Real, publicly reported string/regex soundness bugs, run on the
  affected and the fixed releases:
  - [Z3 #4794](https://github.com/Z3Prover/z3/issues/4794): wrong `unsat` in Z3 4.8.9, fixed in 4.8.10;
  - [Z3 #10492](https://github.com/Z3Prover/z3/issues/10492): wrong `sat` with an invalid model in Z3 5.0.0, fixed in 5.1.0;
  - [cvc5 #9784](https://github.com/cvc5/cvc5/issues/9784): wrong `unsat` from a bad regex rewrite in cvc5 1.0.5, fixed in 1.0.7.

  Students see why a wrong `unsat` is the dangerous direction for policy verification, and
  one defence: cross-checking solvers.
- **Part D (resources).** The same query is answered by cvc5 in under a second and gives
  `unknown` in Z3 within 5 s. `unknown` must never be reported as "safe".
- **Learning outcomes.** List what a PROVED result depends on (model, encoding, solver,
  resources) and a defence for each.
