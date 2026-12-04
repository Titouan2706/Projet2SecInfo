#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$script_dir")
python=$root/.conda/bin/python

if [ ! -x "$python" ]; then
    printf '%s\n' 'Conda environment not found. Run ./scripts/setup.sh first.' >&2
    exit 1
fi

if [ "$#" -eq 0 ]; then
    "$python" "$root/main.py" --dashboard-only
else
    "$python" "$root/main.py" "$@"
fi
