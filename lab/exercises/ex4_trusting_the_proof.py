# %% [markdown]
# ![CyBOK logo](../assets/cybok-logo.png)
#
# | | |
# |---|---|
# | **Project** | Automated Reasoning for Cloud IAM: Teaching Provable Access Control with SMT Solvers |
# | **Resource** | Hands-on lab: exercise 4 of 4, student version |
# | **Title** | Exercise 4: When can we trust a proof? |
# | **Time** | ~35 minutes |
# | **Prerequisites** | Python; no background in logic is assumed; Exercises 1–3 |
# | **How to use it** | run the cells from top to bottom; fill in each `...` marked `# <-- fill in` |
#
# Resource developed through funding provided to the Cyber Security Body of Knowledge, 2026.
#
# CyBOK © Crown Copyright, The National Cyber Security Centre 2026. This information is licensed under the Open Government Licence v3.0. To view this licence, visit <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.
#
# When you use this information under the Open Government Licence, you should include the following attribution: CyBOK Wiki: feasibility study Documentation © Crown Copyright, The National Cyber Security Centre 2026, licensed under the Open Government Licence <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

# %% [markdown]
# # Exercise 4: When can we trust a proof?
#
# **Time:** ~35 minutes
#
# **You will learn to**
# * list what a "PROVED" answer depends on: the **model**, the **encoding**, the **solver**
#   and the **resources** it was given;
# * recognise one way each of these can fail, and a defence against it.
#
# Most of the code in this exercise is already written. Your job is mainly to run it, read the
# results and answer the questions.
#
# ## Should PROVED be merged automatically?
#
# In Exercises 1–3 you trusted every PROVED the analyser printed. Your manager now wants to go
# further: run the analyser automatically on every policy change, block the changes that fail,
# and **merge the PROVED ones without a human review**. AWS does something similar at a much
# larger scale: Zelkova answers on the order of a billion queries a day, and customers act on
# its answers without seeing the formulas. Before you agree, you have to write down when a
# PROVED can be trusted, and what could make it wrong.
#
# ## What does PROVED actually say?
#
# A PROVED result means: *the solver reports that the formula ¬property ∧ domain, produced by
# our encoder from our model of IAM, is unsatisfiable.* Each part of that sentence can fail,
# and each part of this exercise looks at one of them:
#
# | Part | Layer | The question |
# |---|---|---|
# | A | **model** | does our picture of "all possible requests" include every real request? |
# | B | **encoding** | does the formula mean the same as IAM's rules? |
# | C | **solver** | is the solver's UNSAT correct? |
# | D | **resources** | what if the solver cannot answer at all? |

# %% [markdown]
# ## Part A: Assumptions about the world (the model)
#
# There are two ways to write a "read-only" policy:
# * an **allow-list** names exactly what is allowed (`"Action": ["s3:GetObject"]`), as in the
#   fixed policy of Exercise 2;
# * a **deny-list** allows something broad and then denies the dangerous parts.
#
# The policy below takes the deny-list approach for `acme-reports`: allow every `...Object`
# action, then deny the four write actions that exist today. Remember that a `Deny` always
# wins over an `Allow`.

# %%
from iamlogic import Analyzer, Request, load_policy, And, Not

denylist = load_policy("reports_denylist")
print(denylist)

closed = Analyzer()                        # default: actions come from a fixed catalogue
closed.prove_allowed_only_if(denylist, closed.req.action_is("s3:GetObject"), "read-only (closed world)")

# %% [markdown]
# PROVED. But `Analyzer()` assumes by default that every request uses one of the ~60 actions
# in `iamlogic/actions.py` (a *closed world*: nothing exists outside the list). That makes
# counterexamples readable, because the solver cannot invent nonsense actions, but it is an
# assumption. `Analyzer(closed_actions=False)` drops it (an *open world*): any well-formed
# action name such as `s3:AnythingAtAll` is possible.
#
# **Task A1.** Repeat the proof in the open world.

# %%
opened = Analyzer(...)   # <-- fill in: switch off the closed action catalogue
opened.prove_allowed_only_if(denylist, opened.req.action_is("s3:GetObject"), "read-only (open world)")

# %% [markdown]
# **Question A2.** The counterexample uses an action that does not exist. Why is it still a
# real problem? (Hint: AWS adds new S3 actions regularly.) What policy-writing rule follows?

# %% [markdown]
# ## Part B: Who checks the checker? (the encoding)
#
# The analyser is a program that translates IAM policies into formulas, and programs have
# bugs. If the translation gets IAM's rules wrong, the solver correctly answers a question
# about the *wrong* policy.
#
# `BuggyAnalyzer` is a copy of the analyser with **one small mistake** in how it translates
# policies. We do not tell you what it is. Here is the website bucket from Exercise 3, and a
# question from that exercise: *can anyone outside Acme read objects under `public-backup/`?*
# Both analysers answer it:

# %%
from iamlogic.buggy import BuggyAnalyzer

web = load_policy("web_bucket")
for analyser in (Analyzer(), BuggyAnalyzer()):
    q = analyser.req
    question = And(analyser.allows(web), Not(q.account_in("111122223333")), q.action_is("s3:GetObject"),
                   q.resource_matches("arn:aws:s3:::acme-web/public-backup/*"))
    print(type(analyser).__name__, "->", analyser.find(question, "outside reads under public-backup/"), "\n")

# %% [markdown]
# The buggy analyser says NONE: "nobody outside Acme can read the backup". In Exercise 3 you
# saw that this is false. But imagine you had only the buggy analyser: how would you notice?
#
# One answer is to write IAM's rules a **second, independent way** and compare. The function
# `evaluate(policy, request)` in `iamlogic/concrete.py` does exactly what `check` does, but in
# under 80 lines of plain Python, with no formulas and no solver. Because it is short and
# simple, it is easy to read and believe. On its own it can only test one request at a time;
# its job is to catch mistakes in the analyser.
#
# The cell below asks both of them about the same six requests and marks every disagreement.

# %%
from iamlogic.concrete import evaluate

buggy = BuggyAnalyzer()
eve = "arn:aws:iam::999988887777:user/eve"           # someone outside Acme
partner = "arn:aws:iam::444455556666:user/bob"       # the partner
deploy = "arn:aws:iam::111122223333:role/WebDeploy"  # Acme's deployment role
requests = [
    Request(eve, "s3:GetObject", "arn:aws:s3:::acme-web/public/index.html"),
    Request(eve, "s3:GetObject", "arn:aws:s3:::acme-web/public/css/site.css"),
    Request(eve, "s3:GetObject", "arn:aws:s3:::acme-web/private/hr.csv"),
    Request(partner, "s3:GetObject", "arn:aws:s3:::acme-web/logs/2026-03/access.log"),
    Request(deploy, "s3:PutObject", "arn:aws:s3:::acme-web/index.html"),
    Request(deploy, "s3:PutObject", "arn:aws:s3:::acme-web/public/img/logo.png"),
]
print(f"{'buggy':<7}{'evaluate':<10}request")
for req in requests:
    a, b = buggy.check(web, req), evaluate(web, req)
    print(f"{str(a):<7}{str(b):<10}{req.action} {req.resource}{'   <-- DISAGREE' if a != b else ''}")

# %% [markdown]
# **Question B1.** Look at the requests where the two disagree, and at the ones where they
# agree. What do the disagreements have in common? Which IAM wildcard rule does the buggy
# analyser get wrong? (Look at the policy's patterns and at the object keys.)

# %% [markdown]
# Here we picked six requests by hand. Real tools generate thousands of random requests and
# compare automatically. This is **differential testing**: you do not need to know the right
# answer for each request (the hard part of testing), because any disagreement means at least
# one implementation is wrong. AWS checked Zelkova's encoding against the real IAM
# authorisation engine in this way, and the same idea is used to find bugs in compilers and in
# SMT solvers themselves.
#
# **Question B2.** Both implementations could have been written by the same person from the
# same documentation. What kind of mistake can this comparison *not* catch?

# %% [markdown]
# ## Part C: Real solver bugs
#
# SMT solvers are large, heavily optimised programs, and they have bugs too. The folder
# `bugs/` contains three real, publicly reported bugs in the string and regular-expression
# reasoning of Z3 and cvc5, the two solvers used in this lab. Each was found by automated
# solver testing (fuzzing: generating many random formulas and comparing the answers) and
# fixed in the next release:
#
# | Bug | Broken release | Fixed release | Correct answer |
# |---|---|---|---|
# | Z3 #4794 | Z3 4.8.9 | Z3 4.8.10 | SAT |
# | Z3 #10492 | Z3 5.0.0 | Z3 5.1.0 | UNSAT |
# | cvc5 #9784 | cvc5 1.0.5 | cvc5 1.0.7 | SAT |
#
# Each bug comes as a small formula (in SMT-LIB, which you saw at the end of Exercise 2). The
# lab includes the broken and the fixed releases, and the cell below runs every formula on
# both and prints the first line of each answer.

# %%
from iamlogic import zoo

BUG_RUNS = [  # (bug, reproducer file, broken release, fixed release)
    ("Z3 #4794", "z3_4794.smt2", "z3-4.8.9", "z3-4.8.10"),
    ("Z3 #10492", "z3_10492.smt2", "z3-5.0.0", "z3-5.1.0"),
    ("cvc5 #9784", "cvc5_9784_api.py", "cvc5-1.0.5", "cvc5-1.0.7"),
]
def answer(release, reproducer):
    return zoo.run(release, reproducer).splitlines()[0]

print(f"{'bug':<12}{'broken release says':<22}fixed release says")
for bug, reproducer, broken, fixed in BUG_RUNS:
    print(f"{bug:<12}{answer(broken, reproducer):<22}{answer(fixed, reproducer)}")

# %% [markdown]
# **Question C1.** Two of the bugs give a wrong UNSAT, one gives a wrong SAT. In our analyser,
# what would a wrong UNSAT look like to the user? Why is it more dangerous than a wrong SAT?

# %% [markdown]
# **A defence: ask more than one solver.** Zelkova runs several solvers on each query. Mainly
# this is for speed, but a disagreement is also a strong sign of a bug. `cross_check` sends one
# query to both solvers used in this lab. Here: *can anyone outside Acme upload to the website
# bucket?*

# %%
from iamlogic import cross_check

az = Analyzer()
r = az.req
query = And(az.allows(web), Not(r.account_in("111122223333")), r.action_is("s3:PutObject"))
answers = cross_check(az.smtlib(query))

# %% [markdown]
# **Question C2.** Both solvers agree on UNSAT. Are we safe? Use Parts A and B in your answer.

# %% [markdown]
# ## Part D: When the solver gives up
#
# Questions about strings and regular expressions can be very hard, so a solver may answer
# **unknown** or run out of time. The same query can be instant for one solver and hopeless
# for another. The cell below sends the partner question from Exercise 3 ("can the partner
# read anything under `logs/` outside the twelve monthly folders?") to cvc5 and to Z3, with a
# limit of 5 seconds each (`timeout_ms=5000`).

# %%
months = [f"arn:aws:s3:::acme-web/logs/2026-{m:02d}/*" for m in range(1, 13)]
for solver in ("cvc5", "z3"):
    a = Analyzer(solver=solver, timeout_ms=5000)
    q = a.req
    query = And(a.allows(web), q.account_in("444455556666"),
                q.resource_matches("arn:aws:s3:::acme-web/logs/*"), Not(q.resource_matches(*months)))
    print(solver, "->", a.find(query, "partner reads outside monthly folders"))

# %% [markdown]
# **Question D1.** What should an automatic policy check report when the solver says
# `unknown`? Why must it never be shown as "no problems found"?

# %% [markdown]
# ## Summary: what a PROVED depends on
#
# | Layer | Can fail because... | Defence |
# |---|---|---|
# | **Model** | closed-world assumptions (Part A) | state assumptions; prefer allow-lists |
# | **Encoding** | IAM's rules mistranslated (Part B) | differential testing against an independent implementation |
# | **Solver** | solver bugs (Part C) | several solvers; check models; solver testing |
# | **Resources** | `unknown` / timeout (Part D) | report it as unknown, never as safe |
