"""Running reproducers on historical solver releases (Exercise 4).

``tools/install_old_solvers.sh`` installs each release into its own virtual
environment under ``$SOLVER_ZOO`` (default ``lab/.solvers``).
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
ZOO = Path(os.environ.get("SOLVER_ZOO", LAB / ".solvers"))
BUGS = LAB / "bugs"


def installed() -> list[str]:
    return sorted(p.name for p in ZOO.iterdir() if (p / "bin" / "python").exists()) if ZOO.exists() else []


def run(solver: str, reproducer: str, timeout: int = 20) -> str:
    """Run ``reproducer`` (a file in ``lab/bugs``) on an installed release.

    ``solver`` is a directory name in the zoo, e.g. ``"z3-4.8.9"`` or
    ``"cvc5-1.0.5"``. Z3 runs its command-line binary with model validation
    switched on; old cvc5 releases run a Python API script.
    """
    env = ZOO / solver
    if not env.exists():
        raise FileNotFoundError(f"{solver} is not installed -- run tools/install_old_solvers.sh")
    path = BUGS / reproducer
    if solver.startswith("z3"):
        cmd = [str(env / "bin" / "z3"), "model_validate=true", str(path)]
    else:
        cmd = [str(env / "bin" / "python"), "-I", str(path)]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return (out.stdout + out.stderr).strip()
