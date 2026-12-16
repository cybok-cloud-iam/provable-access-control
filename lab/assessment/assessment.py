# %% [markdown]
# ![CyBOK logo](../assets/cybok-logo.png)
#
# | | |
# |---|---|
# | **Project** | Automated Reasoning for Cloud IAM: Teaching Provable Access Control with SMT Solvers |
# | **Resource** | Assessment: starter notebook |
# | **Title** | Assessment: reviewing the Harbour study bucket |
# | **Time** | about 3 hours of independent work |
# | **Prerequisites** | Python; no background in logic is assumed; Exercises 1–4 |
# | **How to use it** | complete every task, keep the outputs, and submit the notebook |
#
# Resource developed through funding provided to the Cyber Security Body of Knowledge, 2026.
#
# CyBOK © Crown Copyright, The National Cyber Security Centre 2026. This information is licensed under the Open Government Licence v3.0. To view this licence, visit <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.
#
# When you use this information under the Open Government Licence, you should include the following attribution: CyBOK Wiki: feasibility study Documentation © Crown Copyright, The National Cyber Security Centre 2026, licensed under the Open Government Licence <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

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
r1 = ...   # <-- fill in: the condition every allowed request must satisfy for R1
print(az.prove_allowed_only_if(policy, r1, "R1"))
# then list the extra actions with az.find_all(...)

# %% [markdown]
# *Your answer:*

# %% [markdown]
# **B2 (8 marks).** Check R2.

# %%
r2 = Or(r.account_in(HARBOUR),
        ...,   # <-- fill in: anyone may access site/
        ...)   # <-- fill in: the university may access shared/
print(az.prove_allowed_only_if(policy, r2, "R2"))

# %% [markdown]
# *Your answer:*

# %% [markdown]
# **B3 (10 marks).** Check R3. Hint: R3 is easiest to state as a search for a violation (an
# allowed request that reads `raw/` and does not come from the data steward). NONE then
# means R3 holds.

# %%
violation = And(allowed,
                ...,   # <-- fill in: the resource is under raw/
                ...,   # <-- fill in: the action reads an object (either version)
                ...)   # <-- fill in: the caller is not the data steward
print(az.find(violation, "R3 violation"))

# %% [markdown]
# *Your answer:*

# %% [markdown]
# **B4 (7 marks).** Check R4 with three `find` queries: someone outside Harbour and the
# university can download a file under `site/`; the university can download a file under
# `shared/`; the data steward can download a file under `raw/`.

# %%
print(az.find(And(allowed, Not(r.account_in(HARBOUR, UNIVERSITY)), r.action_is("s3:GetObject"),
                  r.resource_matches(...)), "public website"))   # <-- fill in
# add the queries for the university and the data steward

# %% [markdown]
# *Your answer:*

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
        "R1": ...,              # <-- your queries from Part B, written with a, q and ok
        "R2": ...,              #     instead of az, r and allowed
        "R3": ...,
        "R4 website": ...,
        "R4 university": ...,
        "R4 steward": ...,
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
        {"Sid": "UniversityReadsSharedResults", "Effect": "Allow",
         "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
         "Action": "s3:Get*", "Resource": "arn:aws:s3:::harbour-study/shared/*"},
        {"Sid": "StaffManageTheBucket", "Effect": "Allow",
         "Principal": {"AWS": "arn:aws:iam::777788889999:root"},
         "Action": "s3:*", "Resource": ["arn:aws:s3:::harbour-study", "arn:aws:s3:::harbour-study/*"]},
        {"Sid": "OnlyStewardReadsRawData", "Effect": "Deny", "Principal": "*",
         "Action": "s3:GetObject", "Resource": "arn:aws:s3:::harbour-study/raw/*",
         "Condition": {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::777788889999:role/DataSteward"}}},
    ],
})
check_all(fixed, az);

# %% [markdown]
# **C2 (10 marks).** Explain each change you made (150 words at most): which requirement
# it fixes, and why it does not take away access that R4 needs.
#
# *Your answer:*

# %% [markdown]
# ## Part D: how far can the proofs be trusted? (25 marks)
#
# **D1 (10 marks).** The analyser assumes that the actions in its catalogue are the only S3
# actions there are. Run `check_all` on your fixed policy with an analyser that drops this
# assumption. If a check fails, explain why and change your fix so that it no longer depends
# on the catalogue. If every check still passes, explain why your fix does not depend on it.

# %%
check_all(fixed, ...);   # <-- fill in: an analyser without the fixed list of actions

# %% [markdown]
# *Your answer:*

# %% [markdown]
# **D2 (5 marks).** Send your R1 and R3 queries for the fixed policy to both solvers with
# `cross_check`. Report what each solver says. What would you conclude if they disagreed?

# %%
cross_check(az.smtlib(...))   # <-- fill in: the negation of R1, for the fixed policy
cross_check(az.smtlib(...))   # <-- fill in: the R3 violation, for the fixed policy

# %% [markdown]
# *Your answer:*

# %% [markdown]
# **D3 (10 marks).** Write a short note to the DPO (300 words at most) about your fixed
# policy. Say what your proofs establish, and what they do not. Mention at least two things
# outside the analysis that could still expose the raw records.
#
# *Your answer:*

# %% [markdown]
# ## Before you submit
#
# * Restart the kernel and run all cells; check that there are no errors.
# * Every *Your answer* cell is filled in, within the word limits.
# * Submit the notebook (`.ipynb`) and an HTML or PDF export of it.
