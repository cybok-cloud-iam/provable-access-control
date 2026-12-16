# %% [markdown]
# # Exercise 3: Wildcards, strings and regular expressions
#
# **Time:** ~35 minutes
#
# **You will learn to**
# * explain how IAM wildcards (`*`, `?`) become regular-expression constraints over strings;
# * use the solver as a search engine: "is *any* object matching this pattern exposed?";
# * recognise the limits of what the IAM wildcard language can express.
#
# ## Background: bucket policies and accounts
#
# **Accounts.** Everything in AWS lives in an **account**, identified by a 12-digit number. A
# company usually has its own accounts; its partners and customers have theirs. Acme's account
# is `111122223333`. The account number is part of every principal's ARN:
# `arn:aws:iam::111122223333:user/alice` is the user `alice` *in Acme's account*.
#
# **Bucket policies.** In Exercises 1 and 2 the policy was attached to a role, so it described what
# *that role* may do. A policy can also be attached to a **bucket**. Such a *bucket policy* (a
# kind of *resource policy*) describes who may use *this bucket*. It is the usual way to share
# a bucket with other accounts, or with everybody. Because it is attached to the bucket, each
# statement needs a **`Principal`** element saying *who* it applies to:
#
# | `Principal` | Meaning |
# |---|---|
# | `"*"` | anyone. In real AWS this even includes anonymous visitors from the internet; our model covers every AWS principal, which is enough to see the problems in this exercise |
# | `{"AWS": "arn:aws:iam::444455556666:root"}` | the account `444455556666` as a whole (any user or role in it that the account itself permits) |
# | `{"AWS": "arn:aws:iam::111122223333:role/WebDeploy"}` | just that one role |
#
# A bucket that is readable by `"*"` is public. Publicly readable buckets
# have been behind many data leaks, which is why AWS added *S3 Block Public Access*. It uses
# Zelkova to decide whether a bucket policy makes data public.
#
# IAM patterns have two wildcards: `*` matches any sequence of characters
# (including none, and including `/`), and `?` matches exactly one character. That is all:
# there is no "digit" or "letter" wildcard. This exercise is about how easily a pattern can
# match more than its author meant.
#
# ## The audit
#
# You are still on Acme's cloud security team. Before the annual security audit, you are asked
# to confirm that the website bucket exposes only what it should.
#
# ## New tools in this exercise
#
# | Code | What it does |
# |---|---|
# | `r.account_in("111122223333", ...)` | condition: the principal belongs to one of these accounts |
# | `r.resource_matches("arn:...*", ...)` | condition: the resource matches one of these IAM-style patterns |
# | `az.prove(claim)` | prove any claim about the request (Exercise 2 used the shortcut `prove_allowed_only_if`) |
# | `Implies(a, b)` | "if `a` then `b`" |
# | `az.find(formula)` | FOUND an example, or **NONE**, which is a proof that no example exists |
# | `wildcard_to_regex(pattern)` | show the regular expression a pattern becomes |
#
# ## Scenario
#
# The bucket `acme-web` serves Acme's public website from the `public/` folder. A partner, a
# web-analytics company with account `444455556666`, may download the monthly log folders
# (`logs/2026-01/`, `logs/2026-02/`, ...). Acme's deployment role `WebDeploy` uploads new
# website content. This is the bucket policy:

# %%
from iamlogic import Analyzer, Request, load_policy, wildcard_to_regex, And, Not, Or, Implies

web = load_policy("web_bucket")   # reads policies/web_bucket.json
print(web)

# %% [markdown]
# How to read it: three statements, one per group of users. `PublicWebsiteContent` lets anyone
# download (`s3:GetObject`) the website files. `PartnerMonthlyLogs` lets the partner's account
# download the log folders. `DeployRoleWrites` lets Acme's own deployment role upload and
# delete anything in the bucket.
#
# ## Part A: Who outside Acme can read what?
#
# The intended property is:
#
# > A principal from **another account** can only read objects under `public/` or the
# > partner's monthly log folders.
#
# We build it in three steps. `external_read` is a formula describing the requests we want to
# reason about: allowed by the policy, made by a principal *not* in Acme's account, and
# downloading an object. `intended` says where such requests are supposed to go. The claim is
# `external_read ⇒ intended`.

# %%
az = Analyzer()
r = az.req
ACME = "111122223333"

external_read = And(az.allows(web), Not(r.account_in(ACME)), r.action_is("s3:GetObject"))
intended = r.resource_matches("arn:aws:s3:::acme-web/public/*",
                              "arn:aws:s3:::acme-web/logs/2026-??/*")
az.prove(Implies(external_read, intended), "external reads stay in public/ and logs/")

# %% [markdown]
# **Question A1.** The counterexample's object key looks harmless. What does it tell you about
# the pattern `arn:aws:s3:::acme-web/public*`? Name two realistic object keys that a website
# team might create that are now public.

# %% [markdown] solution
# **Answer A1.** `public*` has no `/` before the `*`, so it matches every key that merely
# *starts with* the letters `public`: `public` itself, `public-backup/db.sql`,
# `publicity/press-embargoed.pdf`, `public_old/...`. The intended pattern was `public/*`.

# %% [markdown]
# **Task A2.** A backup job writes `public-backup/db.sql`. Test (with `az.check`, as in
# Exercise 2) whether an arbitrary outside user, e.g. `arn:aws:iam::999988887777:user/eve`,
# can download it.

# %%
### BEGIN SOLUTION
az.check(web, Request("arn:aws:iam::999988887777:user/eve", "s3:GetObject",
                      "arn:aws:s3:::acme-web/public-backup/db.sql"))
### STUDENT: az.check(web, Request("arn:aws:iam::999988887777:user/eve",
### STUDENT:                       ...,     # <-- fill in: the action for downloading an object
### STUDENT:                       ...))    # <-- fill in: the ARN of public-backup/db.sql in acme-web
### END SOLUTION

# %% [markdown]
# ## Part B: The solver as a search engine
#
# Testing needed us to guess the key `public-backup/db.sql`. The solver needs no guess: we
# describe *what we are worried about* and it searches every possible key.
#
# **Task B1.** Is any object whose key ends in `.sql` readable from outside Acme?
# (Patterns given to `r.resource_matches` use the same `*`/`?` wildcards as IAM.)

# %%
### BEGIN SOLUTION
az.find(And(external_read, r.resource_matches("arn:aws:s3:::acme-web/*.sql")), "public .sql files")
### STUDENT: az.find(And(external_read, r.resource_matches(...)), "public .sql files")   # <-- fill in: a pattern for "any key in acme-web ending in .sql"
### END SOLUTION

# %% [markdown]
# **Task B2.** Is any object whose key contains `secret` readable from outside Acme? Is any
# object under `private/` readable from outside Acme? Predict, then ask.

# %%
### BEGIN SOLUTION
print(az.find(And(external_read, r.resource_matches("arn:aws:s3:::acme-web/*secret*")), "*secret*"))
print(az.find(And(external_read, r.resource_matches("arn:aws:s3:::acme-web/private/*")), "private/"))
### STUDENT: print(az.find(And(external_read, r.resource_matches(...)), "*secret*"))   # <-- fill in: keys containing "secret"
### STUDENT: print(az.find(And(external_read, r.resource_matches(...)), "private/"))   # <-- fill in: keys under private/
### END SOLUTION

# %% [markdown] solution
# **Answer B2.** Keys containing `secret` are exposed. The solver may show one in the partner's
# log folders (`logs/2026-AA/secret`) or one starting with `public` (`publicsecret`); both are
# real exposures. Nothing under `private/` is exposed, because such keys do not start with
# `public` or `logs/2026-`. The NONE for `private/` is a proof that no
# such key is exposed, as in Exercise 1.

# %% [markdown]
# ## Part C: What does `?` match?
#
# The partner statement uses `logs/2026-??/*`, intended to mean "a monthly folder such as
# `logs/2026-03/`". The contract with the partner covers the monthly web logs only; anything
# else under `logs/` (for example internal notes or other customers' data) must stay private.
#
# **Task C1.** Find an object the partner can read under `logs/` that is **not** in a folder
# named `2026-` followed by two *digits*. There is no "digit" wildcard in IAM, but you can
# list the allowed months: the code below puts the twelve patterns `.../logs/2026-01/*`, ...,
# `.../logs/2026-12/*` in the list `months`, and `r.resource_matches(*months)` means "the
# resource matches one of the patterns in `months`".

# %%
PARTNER = "444455556666"
months = [f"arn:aws:s3:::acme-web/logs/2026-{m:02d}/*" for m in range(1, 13)]
### BEGIN SOLUTION
az.find(And(az.allows(web), r.account_in(PARTNER), r.resource_matches("arn:aws:s3:::acme-web/logs/*"),
            Not(r.resource_matches(*months))), "partner reads outside monthly folders")
### STUDENT: az.find(And(az.allows(web),
### STUDENT:             r.account_in(PARTNER),                                # the partner makes the request
### STUDENT:             r.resource_matches("arn:aws:s3:::acme-web/logs/*"),   # somewhere under logs/
### STUDENT:             Not(...)),     # <-- fill in: but NOT in one of the twelve monthly folders (use `months`)
### STUDENT:         "partner reads outside monthly folders")
### END SOLUTION

# %% [markdown]
# **Question C2.** `?` matches exactly one character of *any* kind. IAM has no character
# classes like `[0-9]`. How would you write the partner statement to grant exactly the twelve
# monthly folders, and how would you check your answer with the solver?

# %% [markdown] solution
# **Answer C2.** List the twelve prefixes explicitly (`.../logs/2026-01/*`, ...,
# `.../logs/2026-12/*`). Check it by proving `partner_allowed ⇒ resource_matches(*months)` and
# by `find`ing an allowed request for some month (so the partner still has access). The solver treats
# `2026-??` as exactly the strings it matches, so the check over `months` is exact.

# %% [markdown]
# ## Part D: How wildcards become regular expressions
#
# IAM's `*` matches any sequence of characters (including `/` and `:`) and `?` matches exactly
# one character. The encoder translates each pattern into an SMT regular expression:

# %%
for pattern in ["arn:aws:s3:::acme-web/public*", "arn:aws:s3:::acme-web/logs/2026-??/*"]:
    print(pattern, "\n   ->", wildcard_to_regex(pattern))

# %% [markdown]
# In SMT-LIB these become `(str.in_re resource (re.++ (str.to_re "...") (re.* re.allchar)))`.
# The solver reasons with the theory of **strings and regular expressions**, so it can answer
# questions about *all* strings in a language, e.g. whether two patterns overlap or whether one
# is contained in another.
#
# **Question D1.** Fix the policy (one character!) and re-run Part A. Which property is proved
# now?
#
# The code below takes the original JSON (`web.source`, a Python dict), makes a copy so that
# `web` itself stays unchanged, edits the `Resource` of the first statement
# (`Statement[0]`, i.e. `PublicWebsiteContent`) and builds a new policy from it.

# %%
from iamlogic import parse_policy
import copy

doc = copy.deepcopy(web.source)
### BEGIN SOLUTION
doc["Statement"][0]["Resource"] = "arn:aws:s3:::acme-web/public/*"
### STUDENT: doc["Statement"][0]["Resource"] = "arn:aws:s3:::acme-web/public*"  # <-- fix
### END SOLUTION
web_fixed = parse_policy(doc)
external_read_fixed = And(az.allows(web_fixed), Not(r.account_in(ACME)), r.action_is("s3:GetObject"))
az.prove(Implies(external_read_fixed, intended), "fixed: external reads stay in public/ and logs/")

# %% [markdown]
# **Why PROVED, after Part C?** Look back at `intended` in Part A: it uses the same pattern,
# `logs/2026-??/*`, as the partner statement. So the proof shows only that outside readers stay
# within `public/` and whatever `logs/2026-??/` matches, and that includes `logs/2026-13/` and
# `logs/2026-AA/`. The answer is correct for the property the solver was given, but that
# property is looser than the requirement. A proof covers only the property you wrote, so
# check that it says what you mean.
#
# **Task D2.** Prove a stricter property: outside readers stay within `public/` and the twelve
# monthly folders in `months`. What does the solver say, and why?

# %%
### BEGIN SOLUTION
intended_exact = r.resource_matches("arn:aws:s3:::acme-web/public/*", *months)
### STUDENT: intended_exact = r.resource_matches("arn:aws:s3:::acme-web/public/*", ...)   # <-- fill in: the twelve patterns, written *months as in Part C
### END SOLUTION
az.prove(Implies(external_read_fixed, intended_exact), "fixed: external reads stay in public/ and the twelve months")

# %% [markdown] solution
# **Answer D2.** COUNTEREXAMPLE: the partner can still read a folder such as `logs/2026-AA/`,
# because the partner statement still says `logs/2026-??/*`. The fix in D1 closed the `public`
# leak but not the `??` one. Listing the twelve months in the policy, as in Question C2, makes
# this proof succeed.

# %% [markdown]
# ## Summary
#
# Instead of guessing test keys, describe the objects you are worried about (`*.sql`) and ask
# the solver whether any is exposed. A missing `/` or a loose `?` is easy to overlook in
# review.
