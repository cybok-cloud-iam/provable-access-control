# %% [markdown]
# # Assessment: reviewing the Harbour study bucket
#
# **Time:** about 3 hours of independent work
#
# This is an individual assessment. It uses only the tools from Exercises 1–4. Work through
# the parts in order, write your answers in the cells marked *Your answer*, and keep the
# outputs of every code cell: the marker reads the solver's answers in your notebook. Before
# you submit, restart the kernel and run all cells once, so that the outputs match the code.
#
# Marks are shown next to each task (100 in total). The marking rubric is in the assessment
# brief.
#
# ## The scenario
#
# Harbour Health Research runs a clinical study. Everything the study stores in AWS sits in
# one S3 bucket, `harbour-study`, owned by Harbour's AWS account `777788889999`. The bucket
# has three areas:
#
# | Prefix | What it holds | Who needs it |
# |---|---|---|
# | `site/` | the public study website (pages, images, the consent form) | anyone on the internet |
# | `shared/` | aggregated results for the partner university | the university's AWS account `123456789012` |
# | `raw/` | pseudonymised patient records, one file per participant | the data steward only (role `DataSteward` in Harbour's account) |
#
# Versioning is switched on for the bucket, so S3 keeps every earlier version of every
# object.
#
# Harbour's data protection officer (DPO) has written down four requirements for the bucket
# policy:
#
# * **R1.** Principals outside Harbour's account may only download objects
#   (`s3:GetObject`). They may not read ACLs, tags or earlier versions, and may not change
#   anything.
# * **R2.** Principals outside Harbour's account may only access objects under `site/`. The
#   university may, in addition, access objects under `shared/`.
# * **R3.** Nobody except the `DataSteward` role may read the contents of objects under
#   `raw/`, either the current version (`s3:GetObject`) or an earlier one
#   (`s3:GetObjectVersion`).
# * **R4.** The policy must still let people do their jobs: anyone can download the website,
#   the university can download shared results, and the data steward can download raw
#   records.
#
# An engineer has written the bucket policy below and asks you to review it against these
# requirements. You are the reviewer.
#
# ## Tools
#
# Everything you need was introduced in the exercises:
#
# | Code | Use |
# |---|---|
# | `az.check(policy, Request(principal, action, resource))` | is one concrete request allowed? |
# | `az.prove_allowed_only_if(policy, condition)` | prove that every allowed request satisfies `condition` |
# | `az.find(formula)` | find a request that makes `formula` true; NONE means there is none |
# | `az.find_all(formula, limit)` | list several different requests |
# | `r.action_is(...)`, `r.resource_matches(...)`, `r.account_in(...)`, `r.principal_is(...)` | conditions on the symbolic request |
# | `And`, `Or`, `Not` | combine conditions |
# | `parse_policy({...})` | build a policy from a Python dict |
# | `Analyzer(closed_actions=False)` | an analyser that does not assume a fixed list of actions |
# | `cross_check(az.smtlib(formula))` | send the same query to cvc5 and Z3 |

# %%
from iamlogic import Analyzer, Request, load_policy, parse_policy, cross_check, And, Or, Not

policy = load_policy("study_data")      # policies/study_data.json
print(policy)

az = Analyzer()
r = az.req
allowed = az.allows(policy)

HARBOUR = "777788889999"
UNIVERSITY = "123456789012"
STEWARD = "arn:aws:iam::777788889999:role/DataSteward"

# %% [markdown]
# ## Part A: reading the policy (15 marks)
#
# **A1 (6 marks).** For each of the four statements, say in one or two sentences who it
# applies to, what they may (or may not) do, and on which objects.
#
# *Your answer:*

# %% [markdown] solution
# **Model answer A1.**
# * `StudyWebsiteIsPublic`: anyone (`"Principal": "*"`) may download any object whose key
#   starts with `site/`.
# * `UniversityReadsSharedResults`: any principal in the university's account may use every
#   S3 action whose name starts with `Get` on objects under `shared/`.
# * `StaffManageTheBucket`: principals in Harbour's account may do anything (`s3:*`) on the
#   bucket and every object in it.
# * `OnlyStewardReadsRawData`: denies `s3:GetObject` on objects under `raw/` to every
#   principal except the role `DataSteward`.

# %% [markdown]
# **A2 (9 marks).** For each request below, first predict whether the policy allows it and
# say which statements decide the outcome. Then run the cell to check your prediction. If a
# prediction was wrong, explain what you missed.
#
# 1. `eve`, a user in an unrelated account (`999988887777`), downloads `site/index.html`.
# 2. `lee`, a user in the university's account, downloads `raw/p001.csv`.
# 3. `sam`, a user in Harbour's account, downloads `raw/p001.csv`.

# %%
requests = [
    Request("arn:aws:iam::999988887777:user/eve", "s3:GetObject", "arn:aws:s3:::harbour-study/site/index.html"),
    Request("arn:aws:iam::123456789012:user/lee", "s3:GetObject", "arn:aws:s3:::harbour-study/raw/p001.csv"),
    Request("arn:aws:iam::777788889999:user/sam", "s3:GetObject", "arn:aws:s3:::harbour-study/raw/p001.csv"),
]
for q in requests:
    print("allowed" if az.check(policy, q) else "denied ", " ", q.principal, "->", q.resource)

# %% [markdown]
# *Your answer:*

# %% [markdown] solution
# **Model answer A2.**
# 1. Allowed by `StudyWebsiteIsPublic`; no Deny applies to `site/`.
# 2. Denied. No Allow statement covers `raw/` for the university (its statement only covers
#    `shared/`), so default deny applies. The Deny also matches, but it is not needed.
# 3. Denied. `StaffManageTheBucket` allows it, but `OnlyStewardReadsRawData` matches because
#    `sam` is not the `DataSteward` role, and an explicit Deny wins.

# %% [markdown]
# ## Part B: checking the requirements (35 marks)
#
# For each requirement, write the query, run it, and report what the solver says. When the
# answer is a counterexample, explain which statement causes it and why it matters for
# Harbour.
#
# **B1 (10 marks).** Check R1. If it does not hold, use `find_all` to list every action that
# outside principals are allowed to use apart from `s3:GetObject`.

# %%
### BEGIN SOLUTION
r1 = Or(r.account_in(HARBOUR), r.action_is("s3:GetObject"))
print(az.prove_allowed_only_if(policy, r1, "R1"))
for q in az.find_all(And(allowed, Not(r1)), limit=30):
    print(q.action, "on", q.resource, "by", q.principal)
### STUDENT: r1 = ...   # <-- fill in: the condition every allowed request must satisfy for R1
### STUDENT: print(az.prove_allowed_only_if(policy, r1, "R1"))
### STUDENT: # then list the extra actions with az.find_all(...)
### END SOLUTION

# %% [markdown]
# *Your answer:*

# %% [markdown] solution
# **Model answer B1.** R1 is written as "every allowed request comes from Harbour's account
# or is a `GetObject`". The proof fails. The counterexample is a request from the
# university's account using `s3:GetObjectAcl` on an object under `shared/`. `find_all`
# lists five actions: `s3:GetObjectAcl`, `s3:GetObjectLegalHold`, `s3:GetObjectRetention`,
# `s3:GetObjectTagging` and `s3:GetObjectVersion`. The cause is `"Action": "s3:Get*"` in
# `UniversityReadsSharedResults`: the engineer meant "read", but the wildcard matches every
# action whose name starts with `Get`. `GetObjectVersion` is the serious one: with
# versioning on, the university can download earlier versions of shared files, including
# any that were corrected or withdrawn.

# %% [markdown]
# **B2 (8 marks).** Check R2.

# %%
### BEGIN SOLUTION
r2 = Or(r.account_in(HARBOUR),
        r.resource_matches("arn:aws:s3:::harbour-study/site/*"),
        And(r.account_in(UNIVERSITY), r.resource_matches("arn:aws:s3:::harbour-study/shared/*")))
print(az.prove_allowed_only_if(policy, r2, "R2"))
### STUDENT: r2 = Or(r.account_in(HARBOUR),
### STUDENT:         ...,   # <-- fill in: anyone may access site/
### STUDENT:         ...)   # <-- fill in: the university may access shared/
### STUDENT: print(az.prove_allowed_only_if(policy, r2, "R2"))
### END SOLUTION

# %% [markdown]
# *Your answer:*

# %% [markdown] solution
# **Model answer B2.** PROVED. Every request the policy allows either comes from Harbour,
# or is on `site/`, or comes from the university and is on `shared/`. The resource patterns
# in the policy are right; the problems are in the actions (B1) and in the Deny (B3).

# %% [markdown]
# **B3 (10 marks).** Check R3. Hint: R3 is easiest to state as a search for a violation (an
# allowed request that reads `raw/` and does not come from the data steward). NONE then
# means R3 holds.

# %%
### BEGIN SOLUTION
violation = And(allowed,
                r.resource_matches("arn:aws:s3:::harbour-study/raw/*"),
                r.action_is("s3:GetObject", "s3:GetObjectVersion"),
                Not(r.principal_is(STEWARD)))
print(az.find(violation, "R3 violation"))
### STUDENT: violation = And(allowed,
### STUDENT:                 ...,   # <-- fill in: the resource is under raw/
### STUDENT:                 ...,   # <-- fill in: the action reads an object (either version)
### STUDENT:                 ...)   # <-- fill in: the caller is not the data steward
### STUDENT: print(az.find(violation, "R3 violation"))
### END SOLUTION

# %% [markdown]
# *Your answer:*

# %% [markdown] solution
# **Model answer B3.** FOUND: a principal in Harbour's account (shown as the account root,
# meaning any principal in that account) can use `s3:GetObjectVersion` on an object under
# `raw/`. `StaffManageTheBucket` allows `s3:*`, and `OnlyStewardReadsRawData` only denies
# `s3:GetObject`, so `GetObjectVersion` gets through. Because versioning is on, any member
# of staff whose own IAM permissions allow it can download every patient record by asking
# for a specific version, which defeats the purpose of the Deny.

# %% [markdown]
# **B4 (7 marks).** Check R4 with three `find` queries: someone outside Harbour and the
# university can download a file under `site/`; the university can download a file under
# `shared/`; the data steward can download a file under `raw/`.

# %%
### BEGIN SOLUTION
print(az.find(And(allowed, Not(r.account_in(HARBOUR, UNIVERSITY)), r.action_is("s3:GetObject"),
                  r.resource_matches("arn:aws:s3:::harbour-study/site/*")), "public website"))
print(az.find(And(allowed, r.account_in(UNIVERSITY), r.action_is("s3:GetObject"),
                  r.resource_matches("arn:aws:s3:::harbour-study/shared/*")), "university"))
print(az.find(And(allowed, r.principal_is(STEWARD), r.action_is("s3:GetObject"),
                  r.resource_matches("arn:aws:s3:::harbour-study/raw/*")), "data steward"))
### STUDENT: print(az.find(And(allowed, Not(r.account_in(HARBOUR, UNIVERSITY)), r.action_is("s3:GetObject"),
### STUDENT:                   r.resource_matches(...)), "public website"))   # <-- fill in
### STUDENT: # add the queries for the university and the data steward
### END SOLUTION

# %% [markdown]
# *Your answer:*

# %% [markdown] solution
# **Model answer B4.** All three queries return FOUND, so the current policy does let
# people do their jobs. These queries matter in Part C: a fix that breaks one of them is
# not acceptable.

# %% [markdown]
# ## Part C: fixing the policy (25 marks)
#
# **C1 (15 marks).** First, collect your queries from Part B in the function `check_all`
# below, so that you can run them against any policy and any analyser. Then edit the policy
# in the next cell until R1, R2 and R3 are PROVED and all three R4 queries are FOUND. Change
# as little as you can.

# %%
def check_all(policy, a):
    """Run the R1-R4 checks with analyser ``a``; print and return the results."""
    q = a.req
    ok = a.allows(policy)
    results = {
        ### BEGIN SOLUTION
        "R1": a.prove_allowed_only_if(policy, Or(q.account_in(HARBOUR), q.action_is("s3:GetObject")), "R1"),
        "R2": a.prove_allowed_only_if(policy, Or(
            q.account_in(HARBOUR), q.resource_matches("arn:aws:s3:::harbour-study/site/*"),
            And(q.account_in(UNIVERSITY), q.resource_matches("arn:aws:s3:::harbour-study/shared/*"))), "R2"),
        "R3": a.find(And(ok, q.resource_matches("arn:aws:s3:::harbour-study/raw/*"),
                         q.action_is("s3:GetObject", "s3:GetObjectVersion"), Not(q.principal_is(STEWARD))),
                     "R3 violation"),
        "R4 website": a.find(And(ok, Not(q.account_in(HARBOUR, UNIVERSITY)), q.action_is("s3:GetObject"),
                                 q.resource_matches("arn:aws:s3:::harbour-study/site/*")), "public website"),
        "R4 university": a.find(And(ok, q.account_in(UNIVERSITY), q.action_is("s3:GetObject"),
                                    q.resource_matches("arn:aws:s3:::harbour-study/shared/*")), "university"),
        "R4 steward": a.find(And(ok, q.principal_is(STEWARD), q.action_is("s3:GetObject"),
                                 q.resource_matches("arn:aws:s3:::harbour-study/raw/*")), "data steward"),
        ### STUDENT: "R1": ...,              # <-- your queries from Part B, written with a, q and ok
        ### STUDENT: "R2": ...,              #     instead of az, r and allowed
        ### STUDENT: "R3": ...,
        ### STUDENT: "R4 website": ...,
        ### STUDENT: "R4 university": ...,
        ### STUDENT: "R4 steward": ...,
        ### END SOLUTION
    }
    for name, result in results.items():
        print(f"{name:<14}", "(not written yet)" if result is ... else repr(result).splitlines()[0])
    return results


check_all(policy, az);   # the original policy: R1 and R3 should fail

# %%
fixed = parse_policy({
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "StudyWebsiteIsPublic", "Effect": "Allow", "Principal": "*",
         "Action": "s3:GetObject", "Resource": "arn:aws:s3:::harbour-study/site/*"},
        ### BEGIN SOLUTION
        {"Sid": "UniversityReadsSharedResults", "Effect": "Allow",
         "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
         "Action": "s3:GetObject", "Resource": "arn:aws:s3:::harbour-study/shared/*"},
        {"Sid": "StaffManageTheBucket", "Effect": "Allow",
         "Principal": {"AWS": "arn:aws:iam::777788889999:root"},
         "Action": "s3:*", "Resource": ["arn:aws:s3:::harbour-study", "arn:aws:s3:::harbour-study/*"]},
        {"Sid": "OnlyStewardReadsRawData", "Effect": "Deny", "Principal": "*",
         "Action": ["s3:GetObject", "s3:GetObjectVersion"], "Resource": "arn:aws:s3:::harbour-study/raw/*",
         "Condition": {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::777788889999:role/DataSteward"}}},
        ### STUDENT: {"Sid": "UniversityReadsSharedResults", "Effect": "Allow",
        ### STUDENT:  "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
        ### STUDENT:  "Action": "s3:Get*", "Resource": "arn:aws:s3:::harbour-study/shared/*"},
        ### STUDENT: {"Sid": "StaffManageTheBucket", "Effect": "Allow",
        ### STUDENT:  "Principal": {"AWS": "arn:aws:iam::777788889999:root"},
        ### STUDENT:  "Action": "s3:*", "Resource": ["arn:aws:s3:::harbour-study", "arn:aws:s3:::harbour-study/*"]},
        ### STUDENT: {"Sid": "OnlyStewardReadsRawData", "Effect": "Deny", "Principal": "*",
        ### STUDENT:  "Action": "s3:GetObject", "Resource": "arn:aws:s3:::harbour-study/raw/*",
        ### STUDENT:  "Condition": {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::777788889999:role/DataSteward"}}},
        ### END SOLUTION
    ],
})
check_all(fixed, az);

# %% [markdown]
# **C2 (10 marks).** Explain each change you made (150 words at most): which requirement
# it fixes, and why it does not take away access that R4 needs.
#
# *Your answer:*

# %% [markdown] solution
# **Model answer C2.** Two changes.
# 1. In `UniversityReadsSharedResults`, `s3:Get*` became `s3:GetObject`. This fixes R1: the
#    university can no longer read ACLs, tags, retention settings or earlier versions. R4
#    only needs the university to download current files, which `GetObject` still allows.
# 2. In `OnlyStewardReadsRawData`, the Deny now covers `s3:GetObjectVersion` as well as
#    `s3:GetObject`. This fixes R3. The Deny still excludes the `DataSteward` role, so the
#    steward's access (R4) is unchanged.
#
# Other acceptable fixes for R3: deny `s3:GetObject*`, or deny `s3:*` on `raw/` for everyone
# but the steward (this also blocks staff from uploading raw files, which the brief does not
# forbid, so it needs a sentence of justification).

# %% [markdown]
# ## Part D: how far can the proofs be trusted? (25 marks)
#
# **D1 (10 marks).** The analyser assumes that the actions in its catalogue are the only S3
# actions there are. Run `check_all` on your fixed policy with an analyser that drops this
# assumption. If a check fails, explain why and change your fix so that it no longer depends
# on the catalogue. If every check still passes, explain why your fix does not depend on it.

# %%
### BEGIN SOLUTION
check_all(fixed, Analyzer(closed_actions=False));
### STUDENT: check_all(fixed, ...);   # <-- fill in: an analyser without the fixed list of actions
### END SOLUTION

# %% [markdown]
# *Your answer:*

# %% [markdown] solution
# **Model answer D1.** With the model fix every check still passes. The university's
# statement is an allow-list: it names `s3:GetObject` and nothing else, so an action AWS
# adds later is not allowed to outsiders. R3 only talks about two named actions, so the
# Deny that names both of them does not rely on the catalogue either.
#
# A student who fixed R1 with a deny-list instead (keeping `s3:Get*` for the university
# and adding a Deny for the five extra actions) gets PROVED with the default analyser but a
# counterexample here: an invented action whose name starts with `s3:get`. Full marks need the
# student to notice this, explain that a future `Get...` action would be allowed, and
# switch to an allow-list.

# %% [markdown]
# **D2 (5 marks).** Send your R1 and R3 queries for the fixed policy to both solvers with
# `cross_check`. Report what each solver says. What would you conclude if they disagreed?

# %%
### BEGIN SOLUTION
cross_check(az.smtlib(And(az.allows(fixed), Not(Or(r.account_in(HARBOUR), r.action_is("s3:GetObject"))))))
cross_check(az.smtlib(And(az.allows(fixed), r.resource_matches("arn:aws:s3:::harbour-study/raw/*"),
                          r.action_is("s3:GetObject", "s3:GetObjectVersion"), Not(r.principal_is(STEWARD)))));
### STUDENT: cross_check(az.smtlib(...))   # <-- fill in: the negation of R1, for the fixed policy
### STUDENT: cross_check(az.smtlib(...))   # <-- fill in: the R3 violation, for the fixed policy
### END SOLUTION

# %% [markdown]
# *Your answer:*

# %% [markdown] solution
# **Model answer D2.** Both cvc5 and Z3 answer `unsat` for both queries, within a few
# milliseconds. If they disagreed, at least one solver would be wrong, so neither answer
# could be relied on: the query would be reported as undecided, the disagreement would be
# reduced to a small example and reported to the solver developers (as with the bugs in
# Exercise 4), and the policy would be reviewed by hand in the meantime.

# %% [markdown]
# **D3 (10 marks).** Write a short note to the DPO (300 words at most) about your fixed
# policy. Say what your proofs establish, and what they do not. Mention at least two things
# outside the analysis that could still expose the raw records.
#
# *Your answer:*

# %% [markdown] solution
# **Model answer D3** (points a good note covers; wording will vary).
# * What was shown: for every request this bucket policy could receive, outsiders can only
#   download, only from `site/` (and, for the university, `shared/`), and nobody except the
#   data steward can read the current or earlier versions of raw records. These are proofs
#   over all requests, not tests, and two independent solvers agree.
# * What it rests on: the analyser's model of IAM (one policy, a known list of actions,
#   the condition keys it understands). D1 shows the R1 fix holds even for actions that do
#   not exist yet.
# * Not covered: identity policies in Harbour's account (staff still need their own IAM
#   permission, and a badly written one could let a user act as `DataSteward`, for example
#   through `sts:AssumeRole`); SCPs; object ACLs; who can change the bucket policy itself
#   (`StaffManageTheBucket` lets any staff member with `s3:PutBucketPolicy` permission
#   remove the Deny); stolen data steward credentials; copies of the data outside S3.
# * Recommendation: keep the proofs as an automatic check that runs whenever the policy
#   changes, and review the identity policy of the `DataSteward` role separately.

# %% [markdown]
# ## Before you submit
#
# * Restart the kernel and run all cells; check that there are no errors.
# * Every *Your answer* cell is filled in, within the word limits.
# * Submit the notebook (`.ipynb`) and an HTML or PDF export of it.
