#!/usr/bin/env bash

# Process Isolation Expectation Test
#
# Purpose:
#   Check whether the current user can interact with a chosen Linux process.
#   This is useful in an authorized lab when testing separation between users.
#
# Usage:
#   ./process_isolation_expectation_test.sh PID SIGNAL_EXPECTED ENV_EXPECTED
#
# Expectations must be "allow" or "deny".
#
# Safe same-user example:
#   sleep 300 &
#   TEST_PID=$!
#   ./process_isolation_expectation_test.sh "$TEST_PID" allow allow
#   kill "$TEST_PID"
#
# Cross-user lab example:
#   Run a harmless sleep process as one test user, then run this script as a
#   different unprivileged test user. In a well-isolated setup, "deny deny"
#   may be appropriate. Results depend on Linux /proc and ptrace settings.
#
# IMPORTANT: Only test systems you own or have explicit permission to test.

# We intentionally avoid "set -e" because failed permission checks are normal
# test results. The script must inspect those failures instead of exiting early.

show_usage() {
    echo "Usage: $0 PID SIGNAL_EXPECTED ENV_EXPECTED"
    echo "Example: $0 1234 deny deny"
}

# These small functions keep the report readable without hiding the test logic.
pass() {
    echo "[PASS] $1"
}

fail() {
    echo "[FAIL] $1"
    FAILURES=$((FAILURES + 1))
}

# The script needs exactly three arguments.
if [[ $# -ne 3 ]]; then
    show_usage
    exit 2
fi

PID="$1"
SIGNAL_EXPECTED="$2"
ENV_EXPECTED="$3"
FAILURES=0

# A PID contains digits only. Rejecting other input prevents confusing paths
# such as /proc/abc and makes the test result easier to understand.
if [[ ! "$PID" =~ ^[0-9]+$ ]]; then
    echo "Error: PID must contain digits only."
    exit 2
fi

# Validate both expected values before performing any tests.
if [[ "$SIGNAL_EXPECTED" != "allow" && "$SIGNAL_EXPECTED" != "deny" ]]; then
    echo "Error: SIGNAL_EXPECTED must be allow or deny."
    exit 2
fi

if [[ "$ENV_EXPECTED" != "allow" && "$ENV_EXPECTED" != "deny" ]]; then
    echo "Error: ENV_EXPECTED must be allow or deny."
    exit 2
fi

# /proc/PID exists while a Linux process is running. This also separates a
# missing process from a real permission denial later in the script.
if [[ ! -d "/proc/$PID" ]]; then
    echo "Error: process $PID does not exist."
    exit 2
fi

echo "Process isolation test for PID $PID"
echo "Current user: $(id -un)"
echo "Target process:"
ps -o pid,user,comm -p "$PID"
echo

# TEST 1: `kill -0` sends no signal and does not stop the process. It only asks
# the kernel whether this user has permission to signal the target process.
kill -0 "$PID" 2>/dev/null
RESULT=$?

if [[ $RESULT -eq 0 && "$SIGNAL_EXPECTED" == "allow" ]]; then
    pass "Signal permission is allowed as expected."
elif [[ $RESULT -ne 0 && "$SIGNAL_EXPECTED" == "deny" ]]; then
    pass "Signal permission is denied as expected."
else
    fail "Signal permission did not match expected '$SIGNAL_EXPECTED'."
fi

# TEST 2: A process environment can contain secrets such as tokens. `head -c 0`
# opens /proc/PID/environ but reads zero bytes, so it checks access without
# printing or storing sensitive environment data.
head -c 0 "/proc/$PID/environ" >/dev/null 2>&1
RESULT=$?

if [[ $RESULT -eq 0 && "$ENV_EXPECTED" == "allow" ]]; then
    pass "Environment access is allowed as expected."
elif [[ $RESULT -ne 0 && "$ENV_EXPECTED" == "deny" ]]; then
    pass "Environment access is denied as expected."
else
    fail "Environment access did not match expected '$ENV_EXPECTED'."
fi

echo
if [[ $FAILURES -eq 0 ]]; then
    echo "All isolation expectations matched."
    exit 0
fi

echo "$FAILURES isolation expectation(s) did not match."
exit 1
