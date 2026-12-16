<img src="../lab/assets/cybok-logo.png" alt="CyBOK logo" width="320">

# Assessment brief and marking rubric

| | |
|---|---|
| **Project** | Automated Reasoning for Cloud IAM: Teaching Provable Access Control with SMT Solvers |
| **Resource** | Assessment brief for students, with the marking rubric |
| **Contents** | The task, what to submit, the learning outcomes assessed, and the rubric for each task |
| **Audience** | Students who have completed Exercises 1–4; markers |
| **Companion materials** | Starter notebook `lab/assessment/assessment.ipynb`; marking guide with model answers (`docs/assessment-marking-guide.md`, for markers only) |

Resource developed through funding provided to the Cyber Security Body of Knowledge, 2026.

CyBOK © Crown Copyright, The National Cyber Security Centre 2026. This information is licensed under the Open Government Licence v3.0. To view this licence, visit <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

When you use this information under the Open Government Licence, you should include the following attribution: CyBOK Wiki: feasibility study Documentation © Crown Copyright, The National Cyber Security Centre 2026, licensed under the Open Government Licence <https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/>.

---

## The task in brief

You review the S3 bucket policy of a (fictional) clinical research organisation, Harbour
Health Research, against four requirements from its data protection officer. You use the
`iamlogic` analyser from the lab to prove the requirements or find counterexamples, fix the
policy, and then judge how far the proofs can be trusted.

The scenario, the policy and every task are in the starter notebook,
`lab/assessment/assessment.ipynb`. Open it in the lab environment (Docker or a local
install, as in the exercises). Expect to spend about three hours on it.

| Part | What you do | Marks |
|---|---|---|
| A | Read the policy and evaluate three requests | 15 |
| B | Check each requirement with the solver and explain the results | 35 |
| C | Fix the policy and explain the changes | 25 |
| D | Decide how far the proofs can be trusted, and write a short note to the data protection officer | 25 |
| | **Total** | **100** |

## What to submit

1. The completed notebook (`assessment.ipynb`), with the outputs of every code cell. Restart
   the kernel and run all cells before you save it.
2. An HTML or PDF export of the same notebook (*File → Save and Export Notebook As* in
   JupyterLab).

Word limits are given in the tasks. Text beyond a limit is not marked.

The work is individual. You may use the lab materials, the lecture slides and the AWS
documentation. Follow your institution's rules on academic integrity and on the use of AI
tools. The marker checks your reasoning as well as your answers, so explain what the solver
told you in your own words.

## Learning outcomes assessed

| Learning outcome | Where |
|---|---|
| LO1. Read an AWS IAM policy and say which requests it allows | A1, A2 |
| LO2. Explain how a policy becomes a logical formula over a symbolic request | B1–B3 (writing the queries) |
| LO3. Use an SMT solver to prove a property of every request, or read the counterexample | B1–B4, C1 |
| LO4. Explain why a passing test suite is not a proof | A2, B1, D3 |
| LO5. Say what a proof depends on (model, encoding, solver, resources) and how each can fail | D1–D3 |

## Marking rubric

The rubric is analytic: each task is marked on its own, and the marks are added up. "Query"
means the formula you gave to the solver; "result" means what the solver answered. A code
cell without its output cannot be given marks for the result.

### Part A: reading the policy (15)

| Task | Full marks | Partial marks | Few or no marks |
|---|---|---|---|
| **A1** (6) | All four statements described correctly, including that `s3:Get*` covers more than downloading, and that the Deny exempts the `DataSteward` role. | 3–5: most statements right, but the breadth of `s3:Get*` or the Deny's exception is missed. | 0–2: statements paraphrased without saying who, what and which objects. |
| **A2** (9, 3 per request) | Correct prediction (1), with the statements that decide it, including default deny or an overriding Deny where relevant (2). | A wrong prediction still earns up to 1 of the 2 reasoning marks if the student explains correctly what they missed. | Prediction with no reasoning: 1 at most. |

### Part B: checking the requirements (35)

| Task | Full marks | Partial marks | Few or no marks |
|---|---|---|---|
| **B1** (10) | Query states R1 correctly (3); result reported (1); every extra action listed with `find_all` (2); cause traced to `s3:Get*` (2); impact explained, in particular that `s3:GetObjectVersion` exposes earlier versions because versioning is on (2). | A query that only covers part of R1 (for example, forgets that Harbour's own staff may do anything) loses up to 3 marks; the rest is marked on what the student did with the answer. | Result copied with no explanation of cause or impact: 2 at most. |
| **B2** (8) | Query covers both parts of R2, website for everyone and `shared/` for the university only (5); PROVED reported and correctly read as a statement about every request (3). | Query that lets anyone access `shared/` or leaves out the website: 2–3 for the query. | |
| **B3** (10) | Violation query correct: `raw/`, either read action, not the steward (4); result reported (1); cause explained: the Deny names only `s3:GetObject`, while `s3:*` also allows `s3:GetObjectVersion` (3); impact on patient data explained (2). | A query that uses every `s3:GetObject*` action finds `s3:GetObjectAcl` instead; up to 3 of the 4 query marks if the student notices that reading an ACL is not reading the records. | |
| **B4** (7) | Three correct `find` queries (2 each) and a sentence on what FOUND means here (1). | | |

### Part C: fixing the policy (25)

| Task | Full marks | Partial marks | Few or no marks |
|---|---|---|---|
| **C1** (15) | `check_all` reuses the Part B queries correctly (4); the fixed policy proves R1–R3 (6); all three R4 queries are still FOUND (3); the changes are small and targeted (2). | A fix that also removes access R4 needs, or rewrites the whole policy, loses the corresponding marks even if R1–R3 are proved. | A policy that is changed but never checked with the solver: 3 at most. |
| **C2** (10) | For each change: which requirement it fixes (3) and why the access in R4 survives (2). | Broader changes (for example denying all of `s3:*` on `raw/`) are fine if the student justifies them. | Describes what was changed, not why. |

### Part D: how far can the proofs be trusted? (25)

| Task | Full marks | Partial marks | Few or no marks |
|---|---|---|---|
| **D1** (10) | Open-world analyser used (2); results read correctly (4). Then either: the fix is an allow-list and the student explains why it does not depend on the action list; or a check failed, the student explains that an action AWS adds later would get through, and switches to a fix that holds in both worlds (4). | Results reported but the explanation is generic ("the solver has more freedom"). | Claims that the open-world result shows a bug in the solver. |
| **D2** (5) | Both queries sent to both solvers (2); results reported (1); explains that a disagreement means at least one solver is wrong and the result cannot be used until it is resolved (2). | | |
| **D3** (10) | States precisely what was proved, for which policy and which requests (3); names the assumptions behind it (2); gives at least two realistic ways the raw records could still be exposed that the analysis does not cover (3); readable by a non-specialist and within 300 words (2). | Lists limitations that are true of any tool ("there might be bugs") without linking them to this case: up to half of those marks. | |

### Grade descriptors

For institutions that report a grade rather than a mark, the following is a guide.

| Mark | Typical work |
|---|---|
| 70–100 | All requirements checked with correct queries; a minimal fix that holds in both worlds; a clear, specific note to the DPO. |
| 60–69 | Correct queries and a working fix; some explanations of cause, impact or trust are thin. |
| 50–59 | Most queries correct; the fix works in the closed world; Part D answers are general rather than specific. |
| 40–49 | Some requirements checked correctly; the fix is incomplete or not verified; little on trust. |
| below 40 | The solver's answers are reported but not understood, or large parts are missing. |
