#!/usr/bin/env bash

# File Hash Baseline Test
#
# Purpose:
#   Detect unexpected changes to important files by comparing their current
#   SHA-256 hashes with a trusted baseline. This is a simple defensive threat-
#   hunting technique and a useful junior test-engineer pass/fail exercise.
#
# Usage:
#   ./file_hash_baseline_test.sh BASELINE_FILE
#
# Safe lab example:
#   mkdir -p /tmp/hash-lab
#   cd /tmp/hash-lab
#   echo "approved setting" > app.conf
#   sha256sum app.conf > baseline.sha256
#   /path/to/file_hash_baseline_test.sh baseline.sha256
#
# To create a controlled failure, change the test file and run the test again:
#   echo "unexpected change" >> app.conf
#   /path/to/file_hash_baseline_test.sh baseline.sha256
#
# Security note:
#   A baseline is trustworthy only if it was created from known-good files and
#   stored where an attacker cannot modify it. A matching hash shows that file
#   content is unchanged; it does not prove the entire system is safe.

# Do not use `set -e` here. A hash mismatch is an expected test condition, and
# we want to inspect the command's result and print a clear test report.

show_usage() {
    echo "Usage: $0 BASELINE_FILE"
    echo "Example: $0 baseline.sha256"
}

pass() {
    echo "[PASS] $1"
}

fail() {
    echo "[FAIL] $1"
}

# The script needs one argument: a file produced by the sha256sum command.
if [[ $# -ne 1 ]]; then
    show_usage
    exit 2
fi

BASELINE_FILE="$1"

# Check that sha256sum is installed before trying to use it. `command -v`
# searches the current PATH and returns success when it finds the command.
if ! command -v sha256sum >/dev/null 2>&1; then
    echo "Error: sha256sum is not installed or is not in PATH."
    exit 2
fi

# -f means the path exists and is a regular file. A missing baseline is a setup
# error, not a failed security test, so this condition exits with status 2.
if [[ ! -f "$BASELINE_FILE" ]]; then
    echo "Error: baseline file '$BASELINE_FILE' was not found."
    exit 2
fi

# -s means the file is larger than zero bytes. An empty baseline would test
# nothing and could create a misleading PASS result.
if [[ ! -s "$BASELINE_FILE" ]]; then
    echo "Error: baseline file '$BASELINE_FILE' is empty."
    exit 2
fi

echo "File integrity test"
echo "Baseline: $BASELINE_FILE"
echo

# `sha256sum --check` reads each expected hash and filename from the baseline.
# It prints "OK" when a file matches and "FAILED" when content changed, a file
# is missing, or a baseline line is malformed.
#
# Relative paths are resolved from the directory where this script is run.
# For reliable results, run it from the directory used to create the baseline,
# or create the baseline with absolute file paths.
sha256sum --check "$BASELINE_FILE"
RESULT=$?

echo

# Exit status 0 means every listed file matched. Any nonzero status means at
# least one check failed and should be investigated before restoring anything.
if [[ $RESULT -eq 0 ]]; then
    pass "Every file matches the trusted baseline."
    exit 0
fi

fail "One or more files did not match the trusted baseline."
echo "Review the FAILED lines above and confirm whether changes were approved."
exit 1
