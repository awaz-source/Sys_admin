#!/usr/bin/env bash
# Junior test-engineer practice: verify a trusted command's exit status and
# standard output against a saved expectation. No network access is needed.
#
# Usage: bash cli_regression_test.sh EXIT_CODE EXPECTED_STDOUT COMMAND [ARGS...]
#
# Safe example (from the repository root):
#   expected=$(mktemp)
#   printf '%s\n' 'ready' > "$expected"
#   bash hacking/cli_regression_test.sh 0 "$expected" printf '%s\n' ready
#   bash hacking/cli_regression_test.sh 0 "$expected" printf '%s\n' waiting
#   rm -- "$expected"
#
# The first invocation passes; the second fails. Only run commands you trust
# in an authorized lab. The harness does not sandbox commands or stop them
# from changing files. It does not check stderr, which remains visible.
# Use deterministic output: timestamps, colors and trailing newlines matter.
# Harness exits: 0 pass, 1 mismatch, 2 setup or comparison error.

error() {
    printf '[ERROR] %s\n' "$1" >&2
    exit 2
}

if [[ $# -lt 3 ]]; then
    error "Usage: bash ${0##*/} EXIT_CODE EXPECTED_STDOUT COMMAND [ARGS...]"
fi

expected_status=$1
expected_file=$2
shift 2

# Reserve 126 and above for launch errors and signal-related statuses,
# which this exercise does not attempt to distinguish.
if [[ ! $expected_status =~ ^(0|[1-9][0-9]{0,2})$ ]] ||
   (( expected_status > 125 )); then
    error 'EXIT_CODE must be a decimal integer from 0 through 125.'
fi
[[ -f "$expected_file" && -r "$expected_file" ]] ||
    error 'EXPECTED_STDOUT must be a readable regular file.'
command -v cmp >/dev/null 2>&1 || error 'cmp is required.'

# Use a private temporary file instead of command substitution, which would
# discard trailing newlines. Remove it even when a test fails.
actual_file=$(mktemp) || error 'Could not create a temporary file.'
trap 'rm -f -- "$actual_file"' EXIT
exec 3>"$actual_file" || error 'Could not open the temporary file.'

# Quoted "$@" preserves argument boundaries without eval or shell re-parsing.
# Close the extra descriptor in the tested command after redirecting stdout.
command -- "$@" >&3 3>&-
result=$?
exec 3>&-
if (( result >= 126 )); then
    error "Command returned unsupported status $result."
fi

failed=0
if (( result == expected_status )); then
    printf '[PASS] Exit status: %d.\n' "$result"
else
    printf '[FAIL] Exit status: expected %d, observed %d.\n' "$expected_status" "$result"
    failed=1
fi

# cmp compares bytes. -s suppresses the difference details so captured
# stdout is not copied into the test report. -- ends option processing.
cmp -s -- "$expected_file" "$actual_file"
result=$?
case "$result" in
    0) printf '[PASS] Stdout matched.\n' ;;
    1) printf '[FAIL] Stdout differed.\n'; failed=1 ;;
    *) error 'Could not compare stdout files.' ;;
esac

exit "$failed"
