#!/usr/bin/env bash

# Access Control Expectation Test
# -------------------------------
# This script checks whether the current user can read, write, or execute a path.
# It then compares the actual result with the result written in a test-case file.
#
# Test-case format (use a pipe | between each field):
#   path|permission|expected_result
#
# Valid permissions: read, write, execute
# Valid results:     allow, deny
#
# Usage:
#   ./access_control_expectation_test.sh test_cases.txt
#
# Safe lab example:
#   mkdir -p /tmp/access-lab
#   touch /tmp/access-lab/public.txt
#   chmod 644 /tmp/access-lab/public.txt
#   echo '/tmp/access-lab/public.txt|read|allow' > test_cases.txt
#   ./access_control_expectation_test.sh test_cases.txt
#
# Run this only on systems where you have permission to test access controls.

set -u

# The script expects one argument containing the test-case filename.
if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <test-case-file>"
    exit 2
fi

TEST_FILE="$1"

# -f confirms the path is a regular file.
# -r confirms the current user is allowed to read it.
if [[ ! -f "$TEST_FILE" || ! -r "$TEST_FILE" ]]; then
    echo "Error: cannot read test-case file: $TEST_FILE"
    exit 2
fi

PASS_COUNT=0
FAIL_COUNT=0
LINE_NUMBER=0

echo "Access-control tests running as user: $(id -un)"
echo

# IFS='|' tells read to split each line at the pipe characters.
# The final EXTRA variable helps detect lines containing too many fields.
while IFS='|' read -r PATH_TO_TEST PERMISSION EXPECTED EXTRA || [[ -n "${PATH_TO_TEST:-}" ]]; do
    ((LINE_NUMBER++))

    # Ignore blank lines and lines beginning with # so the file can have notes.
    if [[ -z "$PATH_TO_TEST" || "$PATH_TO_TEST" == \#* ]]; then
        continue
    fi

    # Reject malformed lines instead of silently running an incorrect test.
    if [[ -z "$PERMISSION" || -z "$EXPECTED" || -n "$EXTRA" ]]; then
        echo "[ERROR] Line $LINE_NUMBER does not contain exactly three fields."
        exit 2
    fi

    if [[ "$EXPECTED" != "allow" && "$EXPECTED" != "deny" ]]; then
        echo "[ERROR] Line $LINE_NUMBER has an invalid expected result: $EXPECTED"
        exit 2
    fi

    # Bash file-test operators check access for the user running this script:
    #   -r means readable, -w means writable, and -x means executable.
    # On a directory, -x means the user can traverse or enter the directory.
    case "$PERMISSION" in
        read)
            [[ -r "$PATH_TO_TEST" ]] && ACTUAL="allow" || ACTUAL="deny"
            ;;
        write)
            [[ -w "$PATH_TO_TEST" ]] && ACTUAL="allow" || ACTUAL="deny"
            ;;
        execute)
            [[ -x "$PATH_TO_TEST" ]] && ACTUAL="allow" || ACTUAL="deny"
            ;;
        *)
            echo "[ERROR] Line $LINE_NUMBER has an invalid permission: $PERMISSION"
            exit 2
            ;;
    esac

    # A test passes only when the actual access matches the written expectation.
    if [[ "$ACTUAL" == "$EXPECTED" ]]; then
        printf '[PASS] %-7s expected=%-5s actual=%-5s %s\n' \
            "$PERMISSION" "$EXPECTED" "$ACTUAL" "$PATH_TO_TEST"
        ((PASS_COUNT++))
    else
        printf '[FAIL] %-7s expected=%-5s actual=%-5s %s\n' \
            "$PERMISSION" "$EXPECTED" "$ACTUAL" "$PATH_TO_TEST"
        ((FAIL_COUNT++))
    fi
done < "$TEST_FILE"

echo
echo "Summary: $PASS_COUNT passed, $FAIL_COUNT failed"
echo "Note: sudo, ACLs, SELinux, and container boundaries can affect results."

# Exit code 1 allows a CI job or test procedure to detect failed expectations.
if [[ $FAIL_COUNT -gt 0 ]]; then
    exit 1
fi

exit 0
