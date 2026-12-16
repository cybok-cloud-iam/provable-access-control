#!/usr/bin/env bash
# Install historical solver releases with known string/regex soundness bugs
# (used in Exercise 4). Each version gets its own virtual environment under
# $SOLVER_ZOO (default: lab/.solvers). Requires uv: https://docs.astral.sh/uv/
set -euo pipefail
ZOO="${SOLVER_ZOO:-$(cd "$(dirname "$0")/.." && pwd)/.solvers}"
mkdir -p "$ZOO"

install() {  # install <dir-name> <python-version> <packages...>
  local dir="$ZOO/$1" py="$2"; shift 2
  if [ -x "$dir/bin/python" ]; then echo "already installed: $dir"; return; fi
  uv venv -q --python "$py" "$dir"
  uv pip install -q --python "$dir/bin/python" "$@"
  echo "installed: $dir"
}

# z3 4.8.x wheels import pkg_resources, which setuptools>=70 no longer ships.
install z3-4.8.9  3.12 "z3-solver==4.8.9.0"  "setuptools<70"   # Z3 #4794: wrong unsat
install z3-4.8.10 3.12 "z3-solver==4.8.10.0" "setuptools<70"   # fix for #4794
install z3-5.0.0  3.12 "z3-solver==5.0.0.0"                    # Z3 #10492: wrong sat
install z3-5.1.0  3.12 "z3-solver==5.1.0.0"                    # fix for #10492
# cvc5 1.0.x wheels exist only up to CPython 3.10.
install cvc5-1.0.5 3.10 "cvc5==1.0.5"                          # cvc5 #9784: wrong unsat
install cvc5-1.0.7 3.10 "cvc5==1.0.7"                          # fix for #9784
