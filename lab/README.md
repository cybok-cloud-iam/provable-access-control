<img src="assets/cybok-logo.png" alt="CyBOK logo" width="320">

# Provable Access Control Lab: IAM policies as logic

Hands-on lab for the CyBOK Cloud Security Topic Guide (IAM). Students encode AWS IAM
policies as SMT formulas. They use a solver to **prove** security properties over *every*
possible request, or read the **counterexample** that shows how access leaks. This is the
approach behind AWS Zelkova, IAM Access Analyzer and S3 Block Public Access.

Everything runs offline. No AWS account is needed.

| | |
|---|---|
| **Resource** | Hands-on lab for *Automated Reasoning for Cloud IAM: Teaching Provable Access Control with SMT Solvers* |
| **Contents** | four Jupyter exercises (student and solution versions), the `iamlogic` analyser, IAM policies, real solver bug reproducers, tests, Docker image |
| **Audience** | undergraduate and MSc students who know Python; no background in logic is assumed |
| **Time** | Exercises 1–3 in a 2-hour lab; Exercise 4 (35 min) as homework or a second session |
| **Companion materials** | task bank, lecture slides, assessment and instructor guide in the parent repository |

## Quick start

**Docker (recommended for classrooms)**

```bash
docker build -t iam-smt-lab .
docker run --rm -p 8888:8888 iam-smt-lab
```

Then open <http://localhost:8888> and start with `exercises/ex1_getting_started.ipynb`.

**Local install** (Python ≥ 3.10, using [uv](https://docs.astral.sh/uv/) or pip)

```bash
uv venv && source .venv/bin/activate
uv pip install -e ".[lab]"
tools/install_old_solvers.sh      # optional: historical solver releases for Exercise 4
jupyter lab
```

## The exercises

Students need basic Python (calling functions, lists and dictionaries). No background in
logic, SMT solvers or regular expressions is assumed; each exercise explains the symbols and
patterns it uses when they first appear.

| # | Exercise | Time | Core idea |
|---|---|---|---|
| 1 | Policies as formulas | 20 min | reading policies; a policy as a formula; SAT and UNSAT |
| 2 | Testing versus proving | 40 min | a passing test suite vs a proof; reading counterexamples; fixing and re-proving |
| 3 | Wildcards, strings and regular expressions | 35 min | IAM wildcards as regex; the solver as a search engine |
| 4 | When can we trust a proof? | 35 min | closed-world assumptions, differential testing, real solver soundness bugs |

Each exercise comes in four forms:

- `exercises/exN_*.ipynb` and `exercises/exN_*.py`: student versions. Use the notebook in
  Jupyter, or the script (with `# %%` cells) in VS Code or PyCharm.
- `solutions/exN_*.ipynb` and `solutions/exN_*.py`: complete versions with answers. The
  notebooks are stored with their outputs. Remove this folder before giving the repository
  to students.

The assessment works the same way: `assessment/assessment.ipynb` (and `.py`) is the starter
notebook for students, and `solutions/assessment.ipynb` holds the model answers. The brief,
the rubric and the marking guide are in `docs/` in the parent repository.

## Repository layout

```
iamlogic/       the analyser (about 1,100 lines including comments, written to be read)
  policy.py       JSON policy -> data model; unsupported features raise, never silently ignored
  encoder.py      data model -> SMT formulas (strings, regex, bit-vectors); the domain constraints
  analysis.py     Analyzer: prove / find / compare / equivalent / check
  backends.py     solving through SMT-LIB with cvc5 (default) or Z3
  concrete.py     independent plain-Python evaluator (oracle for differential testing)
  buggy.py        an analyser with one deliberate encoding bug (Exercise 4)
  crosscheck.py   run one query through both solvers
  zoo.py          run reproducers on historical solver releases
policies/       the IAM policies used by the exercises and tests
bugs/           real Z3/cvc5 string-solver soundness bugs (SMT-LIB reproducers)
source/         single source of each exercise and of the assessment (student + solution content)
exercises/      generated student versions        <- what students open
assessment/     generated assessment starter notebook
solutions/      generated solution versions       <- for instructors
tests/          known outcome of every exercise question, differential tests, bug reproduction
tools/          build_exercises.py, install_old_solvers.sh
assets/         the CyBOK logo (used on the cover of every exercise)
```

## For instructors and maintainers

- **Edit an exercise:** change `source/exN_*.py`, then run
  `python tools/build_exercises.py --execute`. Solution code sits between
  `### BEGIN SOLUTION` / `### END SOLUTION` (nbgrader-style). Inside such a block, lines
  starting `### STUDENT: ` give the skeleton students see instead (with `...` placeholders);
  every coding task must have one, and a test checks this. Markdown cells marked
  `# %% [markdown] solution` appear only in the solution version.
- **Check everything still works:** `pytest` (about 30 s). `tests/test_scenarios.py` pins the
  expected answer to every exercise question, so an upgrade of a solver or library cannot
  silently change what students see.
- **Solvers:** formulas are built with Z3's Python API and solved through SMT-LIB. The default
  back-end is cvc5, because on these string/regex queries it is often orders of magnitude
  faster than Z3. Exercise 4 Part D lets students see this for themselves. Versions are pinned
  in `pyproject.toml`.

## Copyright and licence

Resource developed through funding provided to the Cyber Security Body of Knowledge, 2026.

CyBOK © Crown Copyright, The National Cyber Security Centre 2026. This information is licensed under the Open Government Licence v3.0. To view this licence, visit <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

When you use this information under the Open Government Licence, you should include the following attribution: CyBOK Wiki: feasibility study Documentation © Crown Copyright, The National Cyber Security Centre 2026, licensed under the Open Government Licence <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

See [LICENSE.md](LICENSE.md) for what the licence covers and for third-party material.
