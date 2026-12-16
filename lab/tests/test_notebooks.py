"""Student versions are valid Python; solution versions run start to finish."""

import ast
import sys
from pathlib import Path

import pytest

LAB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB / "tools"))
import build_exercises  # noqa: E402

SOURCES = build_exercises.sources()


@pytest.mark.parametrize("src", SOURCES, ids=lambda p: p.stem)
def test_student_version_parses(src):
    _, script = build_exercises.build(build_exercises.parse_cells(src.read_text()), solution=False)
    ast.parse(script)
    assert "### BEGIN SOLUTION" not in script and "Answer" not in script
    # every coding task gives students a skeleton to fill in, not an empty cell
    assert "YOUR CODE HERE" not in script
    # the closing summary must not be swallowed by a preceding solution cell
    assert any(h in script for h in ("## Summary", "## Before Exercise 2", "## What to take from this exercise", "## Before you submit"))


@pytest.mark.parametrize("solution", [False, True], ids=["student", "solution"])
@pytest.mark.parametrize("src", SOURCES, ids=lambda p: p.stem)
def test_cover_sheet(src, solution):
    """CyBOK requires the logo, the funding statement and the copyright statement."""
    nb, script = build_exercises.build(build_exercises.parse_cells(src.read_text()), solution)
    cover = nb.cells[0]
    assert "cybok-logo.png" in cover.attachments
    for text in (cover.source, script):
        assert "CyBOK logo" in text
        assert "funding provided to the Cyber Security Body of Knowledge, 2026" in text
        assert "© Crown Copyright, The National Cyber Security Centre 2026" in text and "Open Government Licence v3.0" in text


@pytest.mark.slow
@pytest.mark.parametrize("src", SOURCES, ids=lambda p: p.stem)
def test_solution_notebook_executes(src):
    from nbclient import NotebookClient
    nb, _ = build_exercises.build(build_exercises.parse_cells(src.read_text()), solution=True)
    NotebookClient(nb, timeout=300, resources={"metadata": {"path": str(LAB)}}).execute()
