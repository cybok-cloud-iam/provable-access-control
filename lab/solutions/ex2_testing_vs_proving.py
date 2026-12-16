# %% [markdown]
# ![CyBOK logo](../assets/cybok-logo.png)
#
# | | |
# |---|---|
# | **Project** | Automated Reasoning for Cloud IAM: Teaching Provable Access Control with SMT Solvers |
# | **Resource** | Hands-on lab: exercise 2 of 4, solution version (with answers, for instructors) |
# | **Title** | Exercise 2: Testing versus proving |
# | **Time** | ~40 minutes |
# | **Prerequisites** | Python; no background in logic is assumed; Exercise 1 |
# | **How to use it** | complete version for instructors; do not give it to students |
#
# Resource developed through funding provided to the Cyber Security Body of Knowledge, 2026.
#
# CyBOK © Crown Copyright, The National Cyber Security Centre 2026. This information is licensed under the Open Government Licence v3.0. To view this licence, visit <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.
#
# When you use this information under the Open Government Licence, you should include the following attribution: CyBOK Wiki: feasibility study Documentation © Crown Copyright, The National Cyber Security Centre 2026, licensed under the Open Government Licence <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

# %% [markdown]
# # Exercise 2: Testing versus proving
#
# **Time:** ~40 minutes
#
# **You will learn to**
# * see why a passing test suite does not show that a policy is safe;
# * state a security requirement as a property of *every* request;
# * ask an SMT solver to **prove** the property, and read the **counterexample** when it is
#   false;
# * list every violation, fix the policy, and prove the fix;
# * check that the fix did not take away access that people need.
#
# ## The review request
#
# In Exercise 1 you saw how the analyser turns a policy into a formula and asks the solver
# about it. Now a real review: engineers at
# Acme do not change permissions directly; they submit a policy for review, like a pull
# request, and you approve or reject it.
#
# Acme keeps its quarterly reports in the bucket `acme-reports`. The analytics team builds
# dashboards from them. Their ticket says: *"Analysts need to list the bucket and read the
# reports."* They must **not** be able to change or delete anything. An engineer wrote this
# policy for the `Analyst` role and asks you to approve it.
#
# New tools in this exercise:
#
# | Code | What it does |
# |---|---|
# | `Request(principal, action, resource)` | one concrete request |
# | `az.check(policy, request)` | is this one request allowed? `True`/`False` (**testing**) |
# | `az.prove_allowed_only_if(policy, condition, label)` | prove that every request `policy` allows satisfies `condition`: **PROVED** or a **COUNTEREXAMPLE** |
# | `az.find_all(formula, limit)` | ask the solver repeatedly, for up to `limit` different requests |
# | `parse_policy({...})` | build a policy from a Python dict written like the JSON |
# | `az.smtlib(formula)` | the text the solver actually receives |

# %%
from iamlogic import Analyzer, Request, load_policy, parse_policy, And, Not

policy = load_policy("analyst_reports")   # reads policies/analyst_reports.json
print(policy)

# %% [markdown]
# Like the handbook policy in Exercise 1, it allows `s3:ListBucket` on the bucket and object
# actions on every object (`arn:aws:s3:::acme-reports/*`). Instead of listing `s3:GetObject`,
# it uses the pattern `s3:*Object`.
#
# ## Part A: The engineer's tests
#
# The engineer checked the policy with five test requests, each with the expected answer.
# Each test asks one question, such as "may alice download `2026-Q1.pdf`?".
# `az.check(policy, request)` evaluates **one concrete request** against the policy and
# returns `True` (allowed) or `False` (denied), just as you did by hand in Exercise 1.

# %%
az = Analyzer()
alice = "arn:aws:iam::111122223333:user/alice"  # an analyst

tests = [  # (request, expected: allowed?)
    (Request(alice, "s3:GetObject", "arn:aws:s3:::acme-reports/2026-Q1.pdf"), True),
    (Request(alice, "s3:ListBucket", "arn:aws:s3:::acme-reports"), True),
    (Request(alice, "s3:DeleteBucket", "arn:aws:s3:::acme-reports"), False),
    (Request(alice, "s3:PutBucketPolicy", "arn:aws:s3:::acme-reports"), False),
    (Request(alice, "s3:GetObject", "arn:aws:s3:::acme-payroll/salaries.csv"), False),
]
for request, expected in tests:
    actual = az.check(policy, request)
    print(f"{'PASS' if actual == expected else 'FAIL'}  {request.action:<18} {request.resource}")

# %% [markdown]
# **Task A1.** Add a test of your own: a request that analysts must **not** be allowed to
# make, on a resource in `acme-reports`. Is it denied?

# %%
my_test = Request(alice, "s3:DeleteObject", "arn:aws:s3:::acme-reports/2026-Q1.pdf")
print("allowed?", az.check(policy, my_test))

# %% [markdown]
# **Question A2.** Think of a second test, with a different action, that might lead you to a
# different conclusion from your first one. (If you are working in a group, compare your
# results with your neighbours'.) Would you approve the policy? How many tests would you need
# before you were *sure* that analysts can never modify or delete a report?

# %% [markdown]
# **Answer A2.** A test with `s3:DeleteObject` or `s3:PutObject` finds that it is allowed; a
# test with a bucket action such as `s3:DeleteBucket` sees it denied.
# Whether testing finds the problem depends on which requests someone happens to think of.
# No finite number of tests covers every action, key and principal.

# %% [markdown]
# ## Part B: Proving
#
# The requirement, written as a property: *whenever a request is allowed, its action is
# `s3:GetObject` or `s3:ListBucket`.* In logic: `allowed ⇒ (action ∈ {GetObject, ListBucket})`.
#
# The symbols: `⇒` is "implies" (if the left side is true, the right side must be too), `∈` is
# "is one of", `∧` is "and", and `¬` is "not". In code they are `Implies`, `action_is`, `And`
# and `Not`.
#
# To **prove** a property, the analyser asks the solver to **find a request that violates it**,
# that is, a request with `allowed ∧ ¬(action ∈ {GetObject, ListBucket})`:
# * **UNSAT** (no such request exists) → the property is **PROVED** for every request;
# * **SAT** → the request the solver found is a **counterexample**.
#
# This is the same kind of `find` question as in Exercise 1 (where NONE meant "no request at
# all"), just aimed at what must *not* happen. Unlike a test suite, an UNSAT answer covers
# every request. `az.prove_allowed_only_if(policy, condition,
# label)` builds that question for you. `r.action_is(...)` is the condition "the action is one
# of these".

# %%
r = az.req                     # the symbolic request, as in Exercise 1
allowed = az.allows(policy)    # the policy as a formula
result = az.prove_allowed_only_if(policy, r.action_is("s3:GetObject", "s3:ListBucket"),
                                  "analysts are read-only")
result

# %% [markdown]
# **Question B1.** Read the counterexample. Which pattern in the policy allows it? Why did
# none of the five tests catch it?

# %% [markdown]
# **Answer B1.** The statement allows `s3:*Object`. The wildcard `*` matches any sequence of
# characters, so `s3:*Object` also covers `s3:PutObject`, `s3:DeleteObject`,
# `s3:RestoreObject` and `s3:ReplicateObject`. The tests only tried actions the author was
# already thinking about.

# %% [markdown]
# ## Part C: How wrong is it?
#
# One counterexample shows the policy is wrong, but not *how* wrong. `az.find_all(formula,
# limit)` asks the solver repeatedly. After each answer it adds a *blocking clause*
# (`action ≠ <the action just found>`), so the next answer must use a different action. It
# stops when the answer is UNSAT (nothing left) or after `limit` answers.
#
# **Task C1.** List every allowed action that is neither `s3:GetObject` nor `s3:ListBucket`.
# The formula is the same violation the proof looked for: allowed, and **not** one of the two
# actions.

# %%
leaks = az.find_all(And(allowed, Not(r.action_is("s3:GetObject", "s3:ListBucket"))), limit=20)
for q in leaks:
    print(q.action, "on", q.resource)

# %% [markdown]
# **Question C2.** Look back at the test you wrote in Task A1. Would a test suite
# have found all of these? Which one would you have been least likely to think of?

# %% [markdown]
# **Answer C2.** A tester might think of `s3:PutObject` and `s3:DeleteObject`, but few would
# think of `s3:RestoreObject` (restore an archived copy) or `s3:ReplicateObject` (used by
# replication). The solver lists all of them because it searches the whole space, not the
# requests someone thought of. The list is complete with respect to the analyser's catalogue
# of actions; Exercise 4 looks at what that assumption means.

# %% [markdown]
# ## Part D: Fix it, then prove it
#
# Before you approve, the policy has to be fixed. `parse_policy` builds a policy from a Python
# dict written exactly like the JSON file, so you can edit it here.
#
# **Task D1.** Edit the `Action` line below so that the policy gives analysts exactly what
# they need, then run the cell. You are done when the solver says **PROVED**.

# %%
fixed = parse_policy({
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "AnalystsReadReports",
        "Effect": "Allow",
        "Action": ["s3:ListBucket", "s3:GetObject"],
        "Resource": ["arn:aws:s3:::acme-reports", "arn:aws:s3:::acme-reports/*"],
    }],
})
az.prove_allowed_only_if(fixed, r.action_is("s3:GetObject", "s3:ListBucket"), "fixed policy is read-only")

# %% [markdown]
# **Task D2.** A policy that allows nothing at all is "read-only" too! Show that analysts can
# still do their job. The ticket asks for two things, so check both: find an allowed
# `s3:GetObject` request on an object in `acme-reports`, and an allowed `s3:ListBucket`
# request on the bucket itself (`arn:aws:s3:::acme-reports`, with no `/*`).

# %%
print(az.find(And(az.allows(fixed), r.action_is("s3:GetObject"),
                  r.resource_matches("arn:aws:s3:::acme-reports/*")), "analysts can still read"))
print(az.find(And(az.allows(fixed), r.action_is("s3:ListBucket"),
                  r.resource_matches("arn:aws:s3:::acme-reports")), "analysts can still list"))

# %% [markdown]
# **Question D3.** Suppose your fix in D1 had kept only `"Action": ["s3:GetObject"]`. What
# would D1 and the two checks in D2 print?

# %% [markdown]
# **Answer D3.** D1 would still print PROVED: a policy that allows less is still read-only. The
# read check would print FOUND, but the list check would print NONE, because nothing allows
# `s3:ListBucket` any more. Only the second check shows that the fix broke part of the ticket,
# which is why every requirement needs its own check.

# %% [markdown]
# ## Part E: Under the hood
#
# This is the SMT-LIB text the solver actually receives for the proof in Part B. SMT-LIB is the
# standard input language that all SMT solvers read. The first `(assert ...)` holds the policy
# formula and the negated property; the second, much longer one describes what a well-formed
# request looks like, and you can skip it.
#
# How to read it:
#
# ```
# (and A B)   (or A B)   (not A)      ; ∧, ∨ and ¬: the operator comes first, then its arguments
# (= action "s3:listbucket")          ; the action is exactly s3:listbucket
# (let ((?x18 ...)) ...)              ; ?x18 is a short name for "...", used further down
# (str.in_re resource R)              ; the string resource is in the regular expression R
# (re.++ R1 R2)                       ; R1 followed by R2
# (str.to_re "abc")                   ; exactly the text abc
# ```
#
# To find where a wildcard pattern went, look for its literal pieces: for the resource pattern
# `arn:aws:s3:::acme-reports/*`, search the output for `"arn:aws:s3:::acme-reports/"`.

# %%
print(az.smtlib(And(allowed, Not(r.action_is("s3:GetObject", "s3:ListBucket"))))[:1500])

# %% [markdown]
# **Question E1.** Find the `str.in_re` term produced by `s3:*Object`. Which SMT-LIB construct
# represents the IAM wildcard `*`?

# %% [markdown]
# **Answer E1.** `(str.in_re action (re.++ (str.to_re "s3:") (re.* re.allchar) (str.to_re
# "object")))`: `*` becomes `(re.* re.allchar)`, "any number of any character". The action
# name is lower-cased because IAM action names are case-insensitive.

# %% [markdown]
# ## What to take from this exercise
# * A test suite samples a few requests; a proof covers every request in the model.
# * The solver proves `P` by showing `¬P` is unsatisfiable; when `P` is false, the model is a
#   concrete request that shows what is wrong.
# * A proof that nothing bad is allowed should be paired with a `find` showing that the
#   intended access still works (Task D2).
