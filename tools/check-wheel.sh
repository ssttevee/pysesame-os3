#!/bin/sh
# Run from repository root using a Python with pip and venv.
set -eu
work=$(mktemp -d "$PWD/.venv-wheel.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
python -m pip wheel --no-deps -w "$work" .
python -m venv "$work/env"
py="$work/env/bin/python"
"$py" -I -m pip install "$work"/*.whl
"$py" -I -m pip check
"$py" -I -m unittest discover -s tests -v
"$py" -I - <<'PY'
import sys
from pathlib import Path
import sesame_protocol
module = Path(sesame_protocol.__file__)
assert module.is_relative_to(sys.prefix)
assert module.with_name('py.typed').is_file()
print('Installed:', module)
PY
mkdir -p dist
cp "$work"/*.whl dist/
