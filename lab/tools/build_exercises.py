"""Build student and solution versions of the exercises from one source.

Sources live in ``source/exN_*.py`` and ``source/assessment.py``, in "percent" format
(as used by Jupytext, VS Code and PyCharm):

    # %% [markdown]
    # Some *Markdown* text.

    # %%
    code()

Solution content is marked in two ways (the code markers are nbgrader's):

* inside a code cell, lines between ``### BEGIN SOLUTION`` and
  ``### END SOLUTION`` become ``...  # YOUR CODE HERE`` for students. If the
  block contains lines ``### STUDENT: <text>``, students get those texts
  instead (useful inside a dict or call, where ``...`` would not fit);
* a cell whose header ends in ``solution`` (``# %% [markdown] solution``) is
  dropped from the student version entirely.

Every output starts with a cover cell (CyBOK logo, key information, funding and copyright
statements), built from the exercise's title and time.

Outputs:
    exercises/exN_*.ipynb, exercises/exN_*.py    student versions
    assessment/assessment.ipynb, .py             the assessment starter notebook
    solutions/exN_*.ipynb, solutions/exN_*.py    full versions (notebooks executed
                                                 with --execute)

Usage:  python tools/build_exercises.py [--execute]
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import nbformat

LAB = Path(__file__).resolve().parent.parent
HEADER = re.compile(r"^# %%(?: \[(markdown)\])?( solution)?\s*$")


def parse_cells(text: str) -> list[dict]:
    cells: list[dict] = []
    for line in text.splitlines():
        m = HEADER.match(line)
        if m:
            cells.append({"kind": "markdown" if m.group(1) else "code",
                          "solution": bool(m.group(2)), "lines": []})
        elif cells:
            cells[-1]["lines"].append(line)
    for c in cells:
        while c["lines"] and not c["lines"][-1].strip():
            c["lines"].pop()
        while c["lines"] and not c["lines"][0].strip():
            c["lines"].pop(0)
    return cells


STUDENT = "### STUDENT:"


def strip_solutions(lines: list[str]) -> list[str]:
    out, block, inside = [], [], False
    for line in lines:
        stripped = line.strip()
        if stripped == "### BEGIN SOLUTION":
            inside, block = True, []
            indent = line[: len(line) - len(line.lstrip())]
        elif stripped == "### END SOLUTION":
            inside = False
            # keep the text after "### STUDENT: " verbatim, so continuation lines stay aligned
            student = [indent + l.strip()[len(STUDENT) + 1:].rstrip()
                       for l in block if l.strip().startswith(STUDENT)]
            out += student or [f"{indent}...  # YOUR CODE HERE"]
        elif inside:
            block.append(line)
        else:
            out.append(line)
    return out


def keep_solutions(lines: list[str]) -> list[str]:
    return [l for l in lines if l.strip() not in ("### BEGIN SOLUTION", "### END SOLUTION")
            and not l.strip().startswith(STUDENT)]


def markdown_source(lines: list[str]) -> str:
    return "\n".join(l[2:] if l.startswith("# ") else l.lstrip("#") for l in lines)


LOGO = LAB / "assets" / "cybok-logo.png"
PROJECT = "Automated Reasoning for Cloud IAM: Teaching Provable Access Control with SMT Solvers"
OGL_URL = "https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/"
STATEMENTS = [
    "Resource developed through funding provided to the Cyber Security Body of Knowledge, 2026.",
    "",
    "CyBOK © Crown Copyright, The National Cyber Security Centre 2026. This information is "
    "licensed under the Open Government Licence v3.0. To view this licence, visit "
    f"<{OGL_URL}>.",
    "",
    "When you use this information under the Open Government Licence, you should include the "
    "following attribution: CyBOK Wiki: feasibility study Documentation © Crown Copyright, The "
    "National Cyber Security Centre 2026, licensed under the Open Government Licence "
    f"<{OGL_URL}>.",
]


def cover_lines(cells: list[dict], solution: bool, logo: str) -> list[str]:
    """The cover sheet required by CyBOK: logo, key information and the statements."""
    first = cells[0]["lines"]
    title = next(l for l in first if l.startswith("# # "))[4:]
    time = next((l.split("**Time:**")[1].strip() for l in first if "**Time:**" in l), "")
    exercises = len(list((LAB / "source").glob("ex*.py")))
    m = re.search(r"Exercise (\d+)", title)
    if m:
        number = int(m.group(1))
        version = "solution version (with answers, for instructors)" if solution else "student version"
        resource = f"Hands-on lab: exercise {number} of {exercises}, {version}"
        before = "" if number == 1 else "; Exercise 1" if number == 2 else f"; Exercises 1–{number - 1}"
        use = ("complete version for instructors; do not give it to students" if solution else
               "run the cells from top to bottom; fill in each `...` marked `# <-- fill in`")
    else:
        version = "model answer (for markers)" if solution else "starter notebook"
        resource = f"Assessment: {version}"
        before = f"; Exercises 1–{exercises}"
        use = ("model answers and marking notes; do not give it to students" if solution else
               "complete every task, keep the outputs, and submit the notebook")
    return [
        f"![CyBOK logo]({logo})",
        "",
        "| | |",
        "|---|---|",
        f"| **Project** | {PROJECT} |",
        f"| **Resource** | {resource} |",
        f"| **Title** | {title} |",
        f"| **Time** | {time} |",
        f"| **Prerequisites** | Python; no background in logic is assumed{before} |",
        f"| **How to use it** | {use} |",
        "",
        *STATEMENTS,
    ]


def logo_attachment() -> dict:
    """The logo, scaled down, as a notebook attachment so a notebook works on its own."""
    import base64
    import io
    from PIL import Image
    im = Image.open(LOGO)
    im.thumbnail((600, 600))
    buf = io.BytesIO()
    im.save(buf, format="PNG", optimize=True)
    return {"cybok-logo.png": {"image/png": base64.b64encode(buf.getvalue()).decode()}}


def build(cells: list[dict], solution: bool) -> tuple[nbformat.NotebookNode, str]:
    nb = nbformat.v4.new_notebook()
    nb.metadata["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
    cover = nbformat.v4.new_markdown_cell(
        "\n".join(cover_lines(cells, solution, "attachment:cybok-logo.png")))
    cover.attachments = logo_attachment()
    nb.cells.append(cover)
    script: list[str] = ["# %% [markdown]",
                         *[f"# {l}".rstrip() for l in cover_lines(cells, solution, "../assets/cybok-logo.png")],
                         ""]
    for c in cells:
        if c["solution"] and not solution:
            continue
        if c["kind"] == "markdown":
            nb.cells.append(nbformat.v4.new_markdown_cell(markdown_source(c["lines"])))
            script += ["# %% [markdown]", *c["lines"], ""]
        else:
            lines = keep_solutions(c["lines"]) if solution else strip_solutions(c["lines"])
            nb.cells.append(nbformat.v4.new_code_cell("\n".join(lines)))
            script += ["# %%", *lines, ""]
    return nb, "\n".join(script).rstrip() + "\n"


def sources() -> list[Path]:
    """The exercises, then the assessment."""
    return sorted((LAB / "source").glob("ex*.py")) + [LAB / "source" / "assessment.py"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--execute", action="store_true", help="run the solution notebooks")
    args = ap.parse_args()
    for src in sources():
        cells = parse_cells(src.read_text())
        student = "exercises" if src.stem.startswith("ex") else "assessment"
        for solution, folder in ((False, student), (True, "solutions")):
            nb, script = build(cells, solution)
            out = LAB / folder
            out.mkdir(exist_ok=True)
            if solution and args.execute:
                from nbclient import NotebookClient
                NotebookClient(nb, timeout=600, resources={"metadata": {"path": str(out)}}).execute()
                for cell in nb.cells:              # drop the run timestamps nbclient records
                    cell.metadata.pop("execution", None)
            nbformat.write(nb, out / f"{src.stem}.ipynb")
            (out / f"{src.stem}.py").write_text(script)
        print(f"built {src.stem}")


if __name__ == "__main__":
    main()
