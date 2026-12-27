#!/bin/sh
# Build a self-contained zipapp (caa-check + dnspython) runnable with any
# Python >= 3.10: python caa-check.pyz --help
set -eu
out=${1:-dist/caa-check.pyz}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python -m pip install --quiet --no-compile --target "$work" .
rm -rf "$work"/bin
# zipapp's generated entry point discards the return value, so provide our
# own to keep the exit codes.
printf 'import sys\n\nfrom caa_check.cli import main\n\nsys.exit(main())\n' > "$work/__main__.py"
mkdir -p "$(dirname "$out")"
python -m zipapp "$work" -p "/usr/bin/env python3" -o "$out"
echo "built $out"
