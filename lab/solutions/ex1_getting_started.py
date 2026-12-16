# %% [markdown]
# ![CyBOK logo](../assets/cybok-logo.png)
#
# | | |
# |---|---|
# | **Project** | Automated Reasoning for Cloud IAM: Teaching Provable Access Control with SMT Solvers |
# | **Resource** | Hands-on lab: exercise 1 of 4, solution version (with answers, for instructors) |
# | **Title** | Exercise 1: Policies as formulas |
# | **Time** | ~20 minutes |
# | **Prerequisites** | Python; no background in logic is assumed |
# | **How to use it** | complete version for instructors; do not give it to students |
#
# Resource developed through funding provided to the Cyber Security Body of Knowledge, 2026.
#
# CyBOK © Crown Copyright, The National Cyber Security Centre 2026. This information is licensed under the Open Government Licence v3.0. To view this licence, visit <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.
#
# When you use this information under the Open Government Licence, you should include the following attribution: CyBOK Wiki: feasibility study Documentation © Crown Copyright, The National Cyber Security Centre 2026, licensed under the Open Government Licence <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

# %% [markdown]
# # Exercise 1: Policies as formulas
#
# **Time:** ~20 minutes
#
# **You will learn to**
# * read an IAM policy;
# * see a policy as a logical **formula** over a *symbolic* request, and evaluate it by hand;
# * ask an SMT solver to **find** a request, and read its answer (SAT or UNSAT).
#
# **Before you start:** you need basic Python (calling functions, lists and dictionaries). You
# do not need any background in logic, SMT solvers or regular expressions; the exercises
# explain each symbol and pattern when it first appears.
#
# ## Background: who may do what in cloud storage?
#
# **Cloud storage.** Amazon S3 stores files, called **objects**, in containers called
# **buckets**. Each object has a **key**, its name inside the bucket, such as `2026-Q1.pdf` or
# `archive/2025/q4.csv`. The `/` is just a character in the key; there are no real folders.
# Every bucket and object is identified by an **ARN** (Amazon Resource Name):
#
# | What | ARN |
# |---|---|
# | the bucket `acme-reports` | `arn:aws:s3:::acme-reports` |
# | the object `2026-Q1.pdf` in that bucket | `arn:aws:s3:::acme-reports/2026-Q1.pdf` |
# | the user `alice` in AWS account `111122223333` | `arn:aws:iam::111122223333:user/alice` |
#
# **Requests.** Every call to AWS, whether it comes from the web console, a script or an
# application, is a **request** with three main parts:
#
# * **principal**: *who* is asking, for example `arn:aws:iam::111122223333:user/alice`;
# * **action**: *what* they want to do, for example `s3:GetObject` (download an object),
#   `s3:ListBucket` (list the keys in a bucket), `s3:PutObject` (upload or overwrite),
#   `s3:DeleteObject`, or `s3:PutBucketPolicy` (change who may access the bucket). S3 alone
#   has more than a hundred actions;
# * **resource**: *what it acts on*, the ARN of a bucket or an object.
#
# **IAM** (Identity and Access Management) decides, for each request, **allow** or **deny**. It
# does this by reading **policies**: JSON documents made of *statements*. A statement says
# "`Effect` (Allow or Deny) these `Action`s on these `Resource`s". A `*` in a name is a
# wildcard that matches any sequence of characters. For a single policy, IAM decides:
#
# > **allowed** = (some `Allow` statement matches) **and not** (some `Deny` statement matches)
#
# So **everything is denied by default**, and an explicit `Deny` always wins over an `Allow`.
#
# A policy can be attached to a **role**. People and applications *assume* the role to get
# its permissions. Such an *identity policy* has no "who" field: it applies to whoever uses
# the role.
#
# A permission that is broader than intended can be enough for a data
# breach. In the 2019 Capital One breach, an attacker obtained the credentials of an IAM role
# that could read far more S3 data than its job needed, and copied data on about 100 million
# customers. AWS now checks policies automatically with **Zelkova**, a tool that turns a
# policy into a logical formula and asks an **SMT solver** questions about it. Zelkova is
# behind IAM Access Analyzer and the "public bucket" warnings in S3. In this lab you build the
# same kind of analysis on a small scale.
#
# ## This exercise
#
# You have just joined Acme Ltd's cloud security team. Before you review real changes
# (Exercise 2), you learn how the analyser sees a policy, using one that is already in use and
# **works as intended**. There is no trick in this exercise.
#
# ## The tools
#
# The lab comes with a small Python library, `iamlogic`, which reads policies, turns them into
# formulas and talks to the SMT solver (cvc5) for you. These are the pieces used in this
# exercise. You do not need to memorise them; each one is explained again where it first
# appears.
#
# | Code | What it does |
# |---|---|
# | `load_policy("name")` | read the policy file `policies/name.json` |
# | `az = Analyzer()` | the analyser: holds the solver and a *symbolic* request `az.req` |
# | `az.allows(policy)` | a formula meaning "the request is allowed by `policy`" |
# | `az.find(formula, label)` | ask the solver for a request that makes `formula` true |
# | `r.action_is(...)`, `r.resource_matches(...)` | formulas: "the action is one of these", "the resource matches this pattern" |
# | `And`, `Not` | combine formulas ("and", "not") |
#
# When a task asks you to write code, most of the code is already there. Replace each `...`
# marked `# <-- fill in` with your own value.
#
# ## The policy
#
# Acme keeps its staff handbook in the bucket `acme-handbook`. Every employee may list the
# bucket and read the handbook, except the unpublished drafts under `drafts/`. This policy is
# attached to the `Employee` role:

# %%
from iamlogic import Analyzer, load_policy, And, Not

policy = load_policy("staff_handbook")   # reads policies/staff_handbook.json
print(policy)

# %% [markdown]
# How to read it: two statements (`Sid` is just a label).
# * `ReadHandbook` **allows** two actions on two resources. `arn:aws:s3:::acme-handbook` is the
#   bucket itself, which `s3:ListBucket` acts on. `arn:aws:s3:::acme-handbook/*` is every
#   object in the bucket, which `s3:GetObject` acts on.
# * `HideDrafts` **denies** downloading anything under `drafts/`. A `Deny` wins over an
#   `Allow`, so drafts cannot be read even though `ReadHandbook` covers every object.

# %% [markdown]
# ## Part A: The policy as a formula
#
# There are infinitely many possible requests (any principal, any object key, any action...).
# To reason about all of them, we describe an *arbitrary* request with **symbolic
# variables**. `r.action` is a string variable whose value has not been chosen,
# much like a function parameter. `az.allows(policy)` does not return `True` or `False`; it
# returns a **formula** over these variables that is true exactly for the requests the policy
# allows:

# %%
az = Analyzer()            # the analyser; uses the cvc5 solver by default
r = az.req                 # the symbolic request: r.principal, r.action, r.resource, ...
allowed = az.allows(policy)
print(allowed)

# %% [markdown]
# Read the formula from the outside in. It has the shape `And(<Allow part>, Not(<Deny part>))`,
# exactly IAM's rule "some Allow matches and no Deny matches".
# * Each statement has become an `And` of "the action matches" and "the resource matches".
# * Action names are compared in lower case, because IAM ignores case in action names.
# * The resource pattern `arn:aws:s3:::acme-handbook/*` has become a regular-expression test,
#   `InRe(resource, ...)`: `Re("arn:aws:s3:::acme-handbook/")` is the literal text,
#   `Star(re.allchar)` is "any characters" (the `*`), and `re.++` joins the pieces.
#
# Plugging values into the formula answers "is this request allowed?" for one request.
#
# **Question A1.** An employee downloads the leave policy: `action = "s3:getobject"`,
# `resource = "arn:aws:s3:::acme-handbook/leave.pdf"`. Is the Allow part true? The Deny part?
# The whole formula?
#
# **Question A2.** The same for a draft: `action = "s3:getobject"`,
# `resource = "arn:aws:s3:::acme-handbook/drafts/2027-plan.pdf"`.

# %% [markdown]
# **Answer A1.** The Allow part is true: the action is `s3:getobject` and the resource starts
# with `arn:aws:s3:::acme-handbook/`. The Deny part is false: the resource does not start with
# `arn:aws:s3:::acme-handbook/drafts/`. So `Not(<Deny part>)` is true and the whole formula is
# true: the request is allowed.
#
# **Answer A2.** The Allow part is true, as before. The Deny part is also true: same action,
# and the resource starts with `arn:aws:s3:::acme-handbook/drafts/`. So `Not(<Deny part>)` is
# false and the whole formula is false: the request is denied.

# %% [markdown]
# ## Part B: Asking the solver
#
# Plugging in values by hand works for one request. The solver works the other way round: you
# give it a formula, and it searches *all* requests. An **SMT solver** is a program that takes
# a formula and either
# * finds values for its variables that make it true: **SAT** (satisfiable). The values are
#   called a **model**; here, a model is a complete request; or
# * establishes that no such values exist: **UNSAT** (unsatisfiable).
#
# `az.find(formula, label)` sends `formula` to the solver. It prints **FOUND** and the request
# when the answer is SAT, and **NONE** when it is UNSAT. The label is only used in the
# printout. First, the simplest question: *is any request allowed at all?*

# %%
az.find(allowed, "any allowed request")

# %% [markdown]
# How to read the result: the solver chose a value for every variable, so the model is a
# complete request. The principal is an arbitrary one, because the policy is attached to a
# role and applies to whoever uses it. The solver happened to pick `s3:ListBucket` on the
# bucket; any allowed request would have been a correct answer.
#
# Now a more useful question: *is any request allowed on a draft?* Combine formulas with
# `And`. `r.resource_matches(pattern)` is the formula "the resource matches this
# pattern"; it uses the same `*` wildcard as IAM.

# %%
az.find(And(allowed, r.resource_matches("arn:aws:s3:::acme-handbook/drafts/*")), "anything on a draft")

# %% [markdown]
# **NONE** does not mean "the solver tried some requests and found nothing". It means the
# formula is UNSAT: the solver has established that **no request at all**, among infinitely
# many, is allowed on a draft.
#
# **Task B1.** Can an employee upload anything to the handbook bucket? Ask the solver for an
# allowed request whose action is `s3:PutObject`. `r.action_is(...)` is the formula "the
# action is one of these".

# %%
az.find(And(allowed, r.action_is("s3:PutObject")), "an allowed upload")

# %% [markdown]
# **Question B2.** The policy has no statement that mentions `s3:PutObject`, and no Deny for
# it either. Why is uploading denied anyway?

# %% [markdown]
# **Answer B2.** A request is allowed only if some Allow statement matches it. No Allow
# statement covers `s3:PutObject`, so the Allow part of the formula is false for every upload
# and the whole formula is false. IAM denies by default: an explicit Deny is needed only to
# override an Allow, as the `drafts/` statement does. This is called an *implicit* deny.

# %% [markdown]
# **Task B3.** Check the other direction: employees must still be able to read the handbook.
# Find an allowed `s3:GetObject` request. Which object did the solver choose? Could it have
# chosen one under `drafts/`?

# %%
az.find(And(allowed, r.action_is("s3:GetObject")), "an allowed download")

# %% [markdown]
# **Answer B3.** FOUND, an object such as `arn:aws:s3:::acme-handbook/A` (the key is just a
# value the solver picked). It could not have chosen a key under `drafts/`: the formula rules
# those out, as the NONE above proved.

# %% [markdown]
# ## Before Exercise 2
# * The analyser turns a policy into a formula over a symbolic request:
#   `And(<Allow part>, Not(<Deny part>))`, with IAM wildcards as regular expressions.
# * The solver answers SAT with a model (a concrete request you can read) or UNSAT, which
#   means no request at all satisfies the formula.
# * Next, in Exercise 2: what testing can and cannot tell you, and how the solver turns
#   UNSAT into a proof.
