<img src="../lab/assets/cybok-logo.png" alt="CyBOK logo" width="320">

# Assessment marking guide

| | |
|---|---|
| **Project** | Automated Reasoning for Cloud IAM: Teaching Provable Access Control with SMT Solvers |
| **Resource** | Marking guide for the assessment. Do not give this to students. |
| **Contents** | The expected solver output for every task, model answers, accepted alternatives, likely mistakes, and how to make a new variant of the assessment |
| **Audience** | Markers and module leaders |
| **Companion materials** | Assessment brief and rubric (`docs/assessment.md`); model-answer notebook (`lab/solutions/assessment.ipynb`) |

Resource developed through funding provided to the Cyber Security Body of Knowledge, 2026.

CyBOK © Crown Copyright, The National Cyber Security Centre 2026. This information is licensed under the Open Government Licence v3.0. To view this licence, visit <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

When you use this information under the Open Government Licence, you should include the following attribution: CyBOK Wiki: feasibility study Documentation © Crown Copyright, The National Cyber Security Centre 2026, licensed under the Open Government Licence <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

---

## Before you start

The model answers, with their outputs, are in `lab/solutions/assessment.ipynb`. The
expected outcome of every task is also pinned by the tests at the end of
`lab/tests/test_scenarios.py`, so if you change the policy or upgrade a solver, `pytest`
tells you whether the answers below still hold.

Remove `lab/solutions/` and `docs/assessment-marking-guide.md` from the copy of the
repository that students receive.

Allow about 20 minutes per script. Read the code cell, then its output, then the
student's explanation. Most of the marks are for the explanation, so a student who wrote a
slightly different query but understood the answer can still do well.

## The planted problems

The policy (`lab/policies/study_data.json`) has two flaws and one requirement that holds:

| Requirement | Outcome on the original policy | Cause |
|---|---|---|
| R1: outsiders may only download | counterexample | `UniversityReadsSharedResults` allows `s3:Get*`, which includes `GetObjectAcl`, `GetObjectLegalHold`, `GetObjectRetention`, `GetObjectTagging` and `GetObjectVersion` |
| R2: outsiders stay in `site/` (and `shared/` for the university) | PROVED | the resource patterns are correct |
| R3: only the steward reads `raw/` | violation found | the Deny names only `s3:GetObject`; `StaffManageTheBucket` allows `s3:*`, so staff can use `s3:GetObjectVersion` |
| R4: the three jobs still work | all FOUND | |

## Task by task

### A1

See the model answer in the notebook. The two points that separate full marks from partial
marks: `s3:Get*` is broader than downloading, and the Deny has an exception for the
`DataSteward` role.

### A2

Expected output: allowed, denied, denied.

The second request is the one students are most likely to get wrong. A student may say it is denied
"because of the Deny". That is true but incomplete: no Allow statement covers `raw/` for the
university, so it would be denied even without the Deny. Give 1 of the 2 reasoning marks to
an answer that only mentions the Deny.

### B1

Expected output: COUNTEREXAMPLE with `s3:GetObjectAcl` (the solver may show a different one
of the five actions in a different environment; any of them is correct), then the five
actions listed above.

Accepted ways to write R1:

```python
az.prove_allowed_only_if(policy, Or(r.account_in(HARBOUR), r.action_is("s3:GetObject")))
az.prove(Implies(And(allowed, Not(r.account_in(HARBOUR))), r.action_is("s3:GetObject")))
az.find(And(allowed, Not(r.account_in(HARBOUR)), Not(r.action_is("s3:GetObject"))))   # NONE = holds
```

Mistakes to look for:

- `prove_allowed_only_if(policy, r.action_is("s3:GetObject"))`, which forgets that Harbour's
  own staff may do anything. The counterexample is then a Harbour request, which the student
  may wrongly report as a flaw. Deduct the query marks; mark the rest on its merits.
- Listing the counterexample but not running `find_all`, so only one action is reported.
- Not connecting `GetObjectVersion` with versioning. The brief says versioning is on; the
  best answers point out that corrected or withdrawn files can still be read.

### B2

Expected output: PROVED.

A likely slip is `Or(r.account_in(HARBOUR, UNIVERSITY), ...)`, which gives the university
access to everything and so proves a weaker requirement. It still says PROVED, which is why
the query marks matter here: check that the university is tied to `shared/`.

### B3

Expected output: FOUND, a principal in Harbour's account (shown as
`arn:aws:iam::777788889999:root`, meaning any principal in that account) using
`s3:GetObjectVersion` on an object under `raw/`.

Students may read `:root` as "the root user". It means the account as a whole: the bucket
policy grants access to the account, and the account's own IAM policies then decide which of
its users and roles can use it. Do not deduct for the misreading unless the explanation
depends on it.

Students who use `r.action_is("s3:GetObject*")` find `s3:GetObjectAcl` first. Reading an ACL
does not reveal patient data, so the query is broader than R3. Up to 3 of 4 query marks if
the student notices this.

### B4

Expected output: three FOUND results. Any query that pins the right principal, the
`GetObject` action and the right prefix is fine.

### C1

The model fix makes two changes: `s3:Get*` becomes `s3:GetObject` in the university's
statement, and the Deny covers `["s3:GetObject", "s3:GetObjectVersion"]`. The expected
output of `check_all(fixed, az)` is PROVED, PROVED, NONE, then FOUND three times.

Other fixes that work in the closed world:

| Fix | R1–R4 | Open world (D1) |
|---|---|---|
| model fix (allow-list for the university, Deny on both read actions) | pass | pass |
| Deny on `s3:GetObject*` instead of the two actions | pass | pass |
| Deny on `s3:*` for `raw/` (except the steward) | pass | pass; needs a sentence on why blocking staff uploads to `raw/` is acceptable |
| keep `s3:Get*`, add a Deny for the five extra actions | pass | **R1 fails** |
| remove `StaffManageTheBucket` | R1–R3 pass, but the data steward query in R4 becomes NONE (nothing else allows the steward in) | not an acceptable fix |

### C2

Look for the reason, not a description of the edit. "Changed `s3:Get*` to `s3:GetObject`"
earns nothing on its own; "this fixes R1 because ..., and the university can still download
results because ..." earns full marks.

### D1

Expected output with the model fix: the same six results as in C1.

If the student kept `s3:Get*` and added a Deny for the five extra actions, R1 now gives a
counterexample with an invented action name that starts with `s3:get`. The task is designed to
show this: a deny-list only blocks the actions it names, so an action AWS adds later would be
allowed. Full marks need the student to say this and switch to an allow-list.

Answers that say the open-world counterexample is "not a real action, so it doesn't matter"
miss the point. Give at most 4 of the 10 marks.

### D2

Expected output: `unsat` from both cvc5 and Z3 for both queries, in a few milliseconds.

### D3

The model answer in the notebook lists the points a good note covers. Points outside the
analysis that a good answer may raise:

- identity policies in Harbour's account (staff need their own IAM permission; a policy that
  lets a user assume the `DataSteward` role would expose the records);
- who can change the bucket policy itself (`StaffManageTheBucket` allows
  `s3:PutBucketPolicy`, so the Deny can be removed by staff);
- SCPs and object ACLs, which the analyser does not model;
- stolen data steward credentials;
- copies of the data outside the bucket.

Generic points ("software has bugs") without a link to this case get at most half of those
marks.

## Making a new variant

To reuse the assessment in a later year without reusing answers, change the policy and keep
the structure:

- swap `s3:Get*` for another over-broad pattern such as `s3:*Object*`, and update the list of
  extra actions in `test_assessment_original_policy_fails_r1_and_r3`;
- change the account IDs, the bucket name or the prefixes (update `source/assessment.py` and
  the tests);
- make the Deny miss a different action, for example a write action if R3 is rewritten to
  be about uploads.

Then run `python tools/build_exercises.py --execute` and `pytest` from `lab/`. If the tests
pass, the model answers in the notebook match the new policy.
