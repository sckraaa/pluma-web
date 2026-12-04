#!/usr/bin/env bash
# Runs the tests of the patch script, each in a process of its own on every
# core: one after another they take most of an hour, as each patches the whole
# upstream.
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1

list() {
	python3 - <<'PY'
import pathlib, sys, unittest
sys.path.insert(0, ".")

def walk(suite):
    for t in suite:
        if isinstance(t, unittest.TestSuite):
            yield from walk(t)
        else:
            yield t.id()

for f in sorted(pathlib.Path(".").glob("*_test.py")):
    for name in walk(unittest.defaultTestLoader.loadTestsFromName(f.stem)):
        print(name)
PY
}

one() {
	local out
	if out=$(python3 -m unittest "$1" 2>&1); then
		echo "ok $1"
	else
		printf 'FAIL %s\n%s\n' "$1" "$out"
		return 1
	fi
}
export -f one

tests=$(list)
test -n "$tests"
# shellcheck disable=SC2016 # expanded by the inner shell
printf '%s\n' "$tests" | xargs -P "$(getconf _NPROCESSORS_ONLN)" -n 1 bash -c 'one "$1"' _
