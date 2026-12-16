<img src="../lab/assets/cybok-logo.png" alt="CyBOK logo" width="320">

# Instructor guide

| | |
|---|---|
| **Project** | Automated Reasoning for Cloud IAM: Teaching Provable Access Control with SMT Solvers |
| **Resource** | Guide for lecturers who teach the materials |
| **Contents** | What is in the package; planning a session; preparing the lab; notes on the lecture, each exercise and the assessment; troubleshooting; background on SMT for lecturers; curriculum mapping; adapting the materials |
| **Audience** | Lecturers and teaching assistants |
| **Companion materials** | Everything else in this repository: task bank, lab, slides, assessment |

Resource developed through funding provided to the Cyber Security Body of Knowledge, 2026.

CyBOK © Crown Copyright, The National Cyber Security Centre 2026. This information is licensed under the Open Government Licence v3.0. To view this licence, visit <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

When you use this information under the Open Government Licence, you should include the following attribution: CyBOK Wiki: feasibility study Documentation © Crown Copyright, The National Cyber Security Centre 2026, licensed under the Open Government Licence <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

---

## 1. What the package is for

Cloud providers no longer rely only on people reading policies and on test requests to
check access control. AWS's Zelkova turns IAM policies into logical formulas and asks SMT
solvers whether a property holds for every possible request. These materials teach that idea
to students who know some Python and nothing about logic. After one lecture and one lab,
students can state a security requirement as a property, prove it or read a counterexample,
fix a policy, and say what a proof does and does not guarantee.

You do not need to know formal methods to teach this. Section 8 gives the background you
need, and every answer students should reach is written down in the solutions and checked by
automated tests.

| Material | Where | Notes |
|---|---|---|
| Lecture slides, about 50 min | `slides/lecture.pptx` | speaker notes with timings on every slide |
| Task bank: overview of the four exercises | `docs/task-bank.md` | one card per exercise |
| Lab: exercises for students | `lab/exercises/` | notebooks and plain `.py` versions |
| Lab: solutions | `lab/solutions/` | executed notebooks with model answers; **not for students** |
| Lab environment | `lab/Dockerfile`, `lab/README.md` | runs offline once built |
| Assessment brief and rubric | `docs/assessment.md`, `lab/assessment/` | for students |
| Assessment marking guide | `docs/assessment-marking-guide.md` | **not for students** |

## 2. Planning a session

The materials are designed for one teaching block of about three hours, plus homework.

| When | What | Time |
|---|---|---|
| Session | Lecture | 50 min |
| Session | Lab: Exercises 1, 2 and 3 | about 95 min, in a 2-hour slot |
| After the session | Exercise 4 | 35 min, as homework or in a second lab |
| Later | Assessment | about 3 hours of independent work |

Undergraduate and MSc students use the same materials. The difference between the two
should show in the written answers (the "why" questions, Exercise 4, Part D of the
assessment) rather than in the code, so there is no separate track.

If you have less time:

- **About 100 minutes.** A 40-minute lecture (skip the "Beyond the lab" section and the
  slide on where policies are attached), then Exercises 1 and 2. Set Exercise 3 as
  homework.
- **Only a lecture.** Use the slides on their own and run the Exercise 2 demo live (see
  section 4).

If you have more time, give Exercise 4 its own lab session and discuss Part C, the real
solver bugs, as a class.

## 3. Preparing the lab

Students need a working environment before the session. Allow time for this the week
before; installing during the lab eats into the exercises.

### Option A: Docker (recommended)

On a machine with Docker and internet access:

```bash
cd lab
docker build -t iam-smt-lab .
```

The build downloads Python packages and six historical solver releases (used in Exercise 4),
so it needs a network connection. The finished image is about 1.4 GB. After that the image
runs offline:

```bash
docker run --rm -p 8888:8888 iam-smt-lab
```

Students open <http://localhost:8888> and start with `exercises/ex1_getting_started.ipynb`.

For a lab room without internet access, build the image once and copy it to the machines:

```bash
docker save iam-smt-lab | gzip > iam-smt-lab.tar.gz
docker load < iam-smt-lab.tar.gz        # on each lab machine
```

### Option B: local install

Students who cannot run Docker can install the lab with Python 3.10 or later and
[uv](https://docs.astral.sh/uv/):

```bash
cd lab
uv venv && source .venv/bin/activate
uv pip install -e ".[lab]"
tools/install_old_solvers.sh      # only needed for Exercise 4, Part C
jupyter lab
```

### Before the session

- [ ] Build the environment on a machine like the students' and run `pytest` in `lab/`. All
      tests should pass; this takes under a minute.
- [ ] Open `exercises/ex1_getting_started.ipynb` and run the first few cells.
- [ ] Make a copy of the repository for students **without** `lab/solutions/` and
      `docs/assessment-marking-guide.md`. The Docker image built from the full repository
      contains the solutions, so build the student image from the student copy.
- [ ] Decide how students will hand in Exercise 4 (if at all) and the assessment.

## 4. The lecture

The slides follow the lab. Every policy, formula and solver answer on them is real output
from the lab, so students recognise it later. The speaker notes give a timing for each slide
and what to say; the first slide's notes have the overall plan.

Two things help:

- **Write the evaluation rule on the board** (`allowed = some Allow matches AND no Deny
  matches`) and leave it there. The rest of the lecture refers back to it.
- **Run one query live.** The Exercise 2 story suits a live demo: show the five passing
  tests, then run the proof and let the counterexample appear. It takes two minutes. Use `lab/solutions/ex2_testing_vs_proving.ipynb`.

The section "Beyond the lab" covers material that is not in the exercises: SCPs and
cross-account access, conditions, `NotAction`, and comparing two versions of a policy. The
lab files `policies/finance_bucket.json`, `data_original.json` and `data_refactored.json` let
you demonstrate these if students ask.

## 5. The exercises

Each exercise sets out a scenario and the `iamlogic` calls it uses, then works through
short parts. Every coding task gives a skeleton with `...` to fill in, so
students never face an empty cell. If a student runs a cell without filling it in, the
analyser stops with "replace the `...` placeholders with your own values first".

The model answer to every question is in `lab/solutions/`, and `lab/tests/test_scenarios.py`
checks that the solver still gives those answers.

### Exercise 1: Policies as formulas (20 min)

A warm-up on a policy with no flaw: read it, see it as a formula, evaluate it by hand, then
ask the solver simple questions.

- Students may be surprised that the solver's example request uses odd values such as
  account `000000000000` or the object `acme-handbook/A`. Explain that the solver picks *any*
  values that make the formula true; the short ones come out first.
- The important moment is NONE. It is a proof: no request satisfying the formula exists. Make sure students hear this before they start Exercise 2.
- Question B2 asks why an upload is denied when no statement mentions it. It is a good place
  to name the implicit deny, which comes back in the assessment.

### Exercise 2: Testing versus proving (40 min)

Students review a policy that allows `s3:*Object` where the author meant "read objects". Five
tests pass; the proof fails with `s3:DeleteObject`; `find_all` lists four write actions;
students fix the policy and prove the fix.

- In Task A1, collect a few students' tests. Some will probably try `DeleteObject` or `PutObject`
  (and find the problem) and some try bucket actions (and do not). Use the spread of
  results to show that whether testing finds a flaw depends on what someone thinks of.
- Few students would have thought of `s3:RestoreObject` or `s3:ReplicateObject`. Ask the
  room who did.
- Part D ("still works") is easy to skip. Insist on it: a policy that allows nothing is also
  read-only. Question D3 shows why each requirement needs its own check: a fix that keeps
  only `s3:GetObject` is still PROVED read-only, and only the listing check fails.

### Exercise 3: Wildcards, strings and regular expressions (35 min)

A public website bucket where `public*` should have been `public/*`, and a partner log share
where `2026-??` matches letters as well as digits.

- The first counterexample has the resource `acme-web/public`, with no file name. Students
  may think this is harmless. Ask them to search for `.sql` files (Part B), which turns it
  into `public-backup/db.sql`.
- The point about `*` crossing `/` comes up again in Exercise 4 (the buggy analyser), so it
  is worth a minute of discussion.
- Students may be puzzled that D1 says PROVED right after Part C showed the `??` problem. The
  property in Part A reuses `logs/2026-??/*`, so the proof says nothing about the twelve
  months. Task D2 uses the stricter property and gets a counterexample. The lesson is to check
  that the property says what you mean.

### Exercise 4: When can we trust a proof? (35 min)

Mostly reading and running code, with written questions. Four parts, one per thing a proof
depends on.

| Part | What students should see |
|---|---|
| A. Model | the deny-list policy is PROVED read-only with the known actions, but gives a counterexample (an invented action such as `s3:oaaobject`) when any action name is allowed |
| B. Encoding | the correct analyser finds an outsider reading `public-backup/`; the buggy one says NONE; 3 of 6 requests disagree with the plain evaluator |
| C. Solver | each bug reproduces: Z3 4.8.9 says `unsat` (4.8.10: `sat`), Z3 5.0.0 says `sat` (5.1.0: `unsat`), cvc5 1.0.5 says `unsat` (1.0.7: `sat`) |
| D. Resources | cvc5 finds a request in under a second; Z3 gives up after 5 seconds with UNKNOWN |

- Part C needs the old solver releases. They are in the Docker image; with a local install,
  run `tools/install_old_solvers.sh` first, otherwise the cell stops with "is not installed".
- Timings in Part D depend on the machine. On a slow machine cvc5 may take a few seconds;
  the contrast with Z3 still holds.
- The hardest question is likely to be why a wrong `unsat` is worse than a wrong `sat`. A
  wrong `sat` comes with a model that can be checked against the policy; a wrong `unsat` looks
  exactly like a proof.

## 6. The assessment

The assessment asks students to review a new policy (a clinical study's bucket) against four
requirements, fix it, and judge how far the proofs can be trusted. It uses only the tools
from the exercises. The brief and rubric are in `docs/assessment.md`; the starter notebook is
`lab/assessment/assessment.ipynb`.

- Release it after Exercise 4, with about two weeks to complete it.
- Marking takes about 20 minutes per script. The marking guide gives the expected output of
  every task, accepted alternatives and likely mistakes.
- Part D1 separates students who understood Exercise 4 from those who did not: a deny-list
  fix passes with the default analyser and fails in the open world.
- The marking guide explains how to make a new variant for a later year, with the tests
  confirming the new answers.

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| `docker run` fails because port 8888 is in use | use another port: `docker run --rm -p 8899:8888 iam-smt-lab` and open `localhost:8899` |
| `ValueError: replace the ... placeholders` | the student ran a skeleton cell without filling it in |
| `ModuleNotFoundError: iamlogic` with a local install | the notebook kernel is not the lab's virtual environment; start `jupyter lab` from the activated environment |
| Exercise 4 Part C: "is not installed" | run `tools/install_old_solvers.sh` (local install only) |
| A query takes a long time | check the student used `Analyzer()` (cvc5) rather than `Analyzer(solver="z3")`; Z3 is much slower on these string queries |
| The solver shows a different example from the solution | usually fine: any request that satisfies the query is correct. The tests check the conclusions, not the exact example |
| `UnsupportedPolicyError` | the policy uses a feature the analyser does not model (for example a `ForAnyValue` or date condition); it refuses rather than give a wrong answer |

## 8. Background for lecturers

This section is enough to answer the questions students are likely to ask.

**SAT and SMT.** A SAT solver takes a formula over true/false variables and either finds
values that make it true (*sat*, with a *model*) or shows that no such values exist
(*unsat*). An SMT solver does the same for formulas over richer types: integers,
bit-vectors, strings and regular expressions. It may also answer *unknown* when it gives up.
Z3 (Microsoft Research) and cvc5 (Stanford and the University of Iowa) are the two best
known; both are open source.

**Proving with a solver.** To prove that a property *P* holds for every value, ask the solver
for a value where *P* is false. If the answer is *unsat*, there is none, so *P* always
holds. If it is *sat*, the model is a counterexample. Every proof in the lab works this way.

**How a policy becomes a formula.** A request is four variables: principal, action, resource
(strings) and context keys (strings, bit-vectors for IP addresses, Booleans). A statement
matches when its action, resource, principal and condition parts all match; a list becomes
an OR; a wildcard becomes a regular expression (`*` is any string, `?` is any one character).
The policy allows a request when some Allow statement matches and no Deny statement does.
`lab/iamlogic/encoder.py` does all of this in a few hundred lines, written to be read.

**How `iamlogic` differs from Zelkova.** `iamlogic` is a teaching tool. It models the parts of
IAM the exercises need, one policy at a time, and refuses policies with features it does not
model. Zelkova covers far more of the IAM language, combines the policy types AWS
evaluates together, and is engineered to answer around a billion queries a day with a
portfolio of solvers, but the translation into logic follows the same steps as `iamlogic`.

**Questions students may ask.**

- *Is this how AWS really does it?* The approach is, as described by Backes et al. (2018) and
  Rungta (2022). The code is not.
- *What about Azure and Google Cloud?* The method carries over, but the rules differ: in Azure
  RBAC, `NotActions` only subtracts from a role's `Actions` and is not a deny; Google Cloud
  IAM uses role bindings with conditions written in CEL, and deny policies are separate. A
  translation into logic must follow each provider's documented rules. AWS is used
  throughout because Zelkova is the best documented industrial example.
- *Can the solver be wrong?* Yes, and Exercise 4 shows three real cases. That is why Zelkova
  runs several solvers and why a proof should be reported with its assumptions.

## 9. Curriculum mapping

| Framework | Area | How the materials address it |
|---|---|---|
| CyBOK | Authentication, Authorisation & Accountability | access-control policies, their semantics and enforcement in the cloud (all exercises) |
| CyBOK | Formal Methods for Security | modelling policies in logic, SMT-based verification, counterexamples, modelling assumptions and soundness (Exercises 2 and 4) |
| CyBOK | Software Security | testing versus verification of security-critical code; differential testing of an analyser (Exercises 2 and 4) |
| CyBOK | Cloud Security Topic Guide | IAM policy assurance, as used in AWS IAM Access Analyzer and S3 Block Public Access |
| ACM/IEEE CS2023 | Security (SEC) | access control, security analysis and assurance |
| ACM/IEEE CS2023 | Mathematical and Statistical Foundations (MSF) | propositional logic and satisfiability, applied |
| ACM/IEEE CS2023 | Software Engineering (SE) | verification and validation: testing versus proof, test oracles |
| SWEBOK v4 | Software Security | security requirements expressed and checked as properties |
| SWEBOK v4 | Software Testing | test adequacy, differential testing, oracles (Exercises 2 and 4) |
| SWEBOK v4 | Mathematical Foundations | logic, sets and strings as used in the encoding |

Mapping of activities to the learning outcomes:

| Learning outcome | Lecture | Exercises | Assessment |
|---|---|---|---|
| LO1. Read an IAM policy and say which requests it allows | IAM in five minutes | 1, 2 | A1, A2 |
| LO2. Explain how a policy becomes a formula | Policies as logic | 1, 2 (Part E), 3 | B1–B3 |
| LO3. Prove a property, or read a counterexample | Policies as logic | 2, 3 | B1–B4, C1 |
| LO4. Explain why passing tests are not a proof | Why this matters; Exercise 2 story | 2 | A2, B1, D3 |
| LO5. Say what a proof depends on and how each part can fail | When can we trust a proof? | 4 | D1–D3 |

## 10. Adapting the materials

Each exercise has a single source file in `lab/source/`. Solution code sits between
`### BEGIN SOLUTION` and `### END SOLUTION`; lines starting `### STUDENT:` give the skeleton
students see instead. After an edit:

```bash
cd lab
python tools/build_exercises.py --execute     # rebuilds exercises/, assessment/ and solutions/
pytest                                        # checks every expected answer
```

If you change a policy, update the matching test in `tests/test_scenarios.py`. The slides
(`slides/lecture.pptx`) can be edited directly in PowerPoint.

## 11. Further reading

- J. Backes et al., "Semantic-based automated reasoning for AWS access policies using SMT",
  FMCAD 2018.
- N. Rungta, "A billion SMT queries a day", CAV 2022.
- AWS documentation: "Policy evaluation logic" and "IAM JSON policy elements reference".
- C. Barrett and C. Tinelli, "Satisfiability modulo theories", in *Handbook of Model
  Checking*, Springer, 2018.
- Z3: <https://github.com/Z3Prover/z3>; cvc5: <https://cvc5.github.io>.
