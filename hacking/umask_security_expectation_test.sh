#!/usr/bin/env bash

# umask Security Expectation Test
#
# Purpose:
#   Verify that the current shell has the expected umask and that a newly
#   created file is not writable by the group or other users. A umask removes
#   permission bits from new files and directories; it does not change old ones.
#
# Usage:
#   ./umask_security_expectation_test.sh EXPECTED_UMASK
#
# Safe lab examples:
#   ( umask 027; ./umask_security_expectation_test.sh 027 )
#   ( umask 002; ./umask_security_expectation_test.sh 027 )
#
# The first example should pass. The second intentionally demonstrates a failed
# expectation because group members can write newly created files.
#
# This script creates and removes only its own temporary test directory. Run it
# only on systems where you are authorized to perform configuration tests.

# Failed expectations are normal test results, so the script does not use
# `set -e`; it records each result and prints a summary instead.

show_usage() {
    echo "Usage: $0 EXPECTED_UMASK"
    echo "Example: $0 027"
}

pass() {
    echo "[PASS] $1"
    PASSES=$((PASSES + 1))
}

fail() {
    echo "[FAIL] $1"
    FAILURES=$((FAILURES + 1))
}

if [[ $# -ne 1 ]]; then
    show_usage
    exit 2
fi

EXPECTED_UMASK="$1"
PASSES=0
FAILURES=0

# Require exactly three octal digits. Each digit must be between 0 and 7.
# Common secure examples include 027 for shared systems and 077 for privacy.
if [[ ! "$EXPECTED_UMASK" =~ ^[0-7]{3}$ ]]; then
    echo "Error: EXPECTED_UMASK must contain three octal digits, such as 027."
    exit 2
fi

for COMMAND in mktemp find grep; do
    if ! command -v "$COMMAND" >/dev/null 2>&1; then
        echo "Error: required command was not found: $COMMAND"
        exit 2
    fi
done

# `umask` is a Bash builtin. It commonly prints four digits, such as 0027.
# Removing one leading zero gives the three-digit form used by this script.
CURRENT_UMASK=$(umask)
CURRENT_UMASK="${CURRENT_UMASK#0}"

# mktemp creates a private directory for the controlled file-creation test.
TEST_DIR=$(mktemp -d)
TEST_FILE="$TEST_DIR/new_file.txt"

cleanup() {
    rm -rf "$TEST_DIR"
}
trap cleanup EXIT

echo "umask security expectation test"
echo "Expected umask: $EXPECTED_UMASK"
echo "Current umask:  $CURRENT_UMASK"
echo

# TEST 1: The configured value must match the written test expectation.
if [[ "$CURRENT_UMASK" == "$EXPECTED_UMASK" ]]; then
    pass "Current umask matches the expected value."
else
    fail "Current umask does not match the expected value."
fi

# TEST 2: touch creates an empty regular file using the current umask.
# `find -perm /0022` matches group-write (0020) or other-write (0002).
# grep succeeds only if find printed a risky file path.
touch "$TEST_FILE"
RESULT=$?

if [[ $RESULT -ne 0 ]]; then
    echo "Error: could not create the controlled test file."
    exit 2
fi

if find "$TEST_FILE" -perm /0022 -print -quit | grep -q .; then
    fail "A new file is writable by the group or other users."
else
    pass "A new file blocks group and other write access."
fi

echo
echo "Summary: $PASSES passed, $FAILURES failed"
echo "Note: applications can set permissions explicitly and bypass shell defaults."

if [[ $FAILURES -gt 0 ]]; then
    exit 1
fi

exit 0
