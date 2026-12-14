#!/usr/bin/env bash

# Sudo Failure Log Hunt
# ---------------------
# Reviews a Linux authentication log for failed or unauthorized sudo activity.
# This is a passive hunt: it reads a log file but does not change the system.
#
# Usage:
#   ./sudo_failure_log_hunt.sh <authentication-log>
#
# Common log locations:
#   Debian/Ubuntu: /var/log/auth.log
#   RHEL/Rocky:    /var/log/secure
#
# Safe lab example:
#   echo 'sudo: labuser : user NOT in sudoers ; COMMAND=/bin/id' > lab-auth.log
#   ./sudo_failure_log_hunt.sh lab-auth.log
#
# Use this only with logs you are authorized to review.
# Exit codes: 0 = no findings, 1 = findings detected, 2 = script error.

set -u

# The script needs one log file as its only argument.
if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <authentication-log>"
    exit 2
fi

LOG_FILE="$1"

# Confirm the path is a regular file and the current user can read it.
if [[ ! -f "$LOG_FILE" || ! -r "$LOG_FILE" ]]; then
    echo "Error: cannot read log file: $LOG_FILE"
    exit 2
fi

# Check for commands used by this script before starting the hunt.
for COMMAND in grep mktemp; do
    if ! command -v "$COMMAND" >/dev/null 2>&1; then
        echo "Error: required command is missing: $COMMAND"
        exit 2
    fi
done

# A temporary file keeps the matching lines separate from the original log.
# The trap removes the temporary file whenever the script exits.
MATCH_FILE=$(mktemp)
trap 'rm -f "$MATCH_FILE"' EXIT

# -E enables the grouped regular expression inside parentheses.
# -i makes matching case-insensitive because log wording can vary.
# The pattern first requires "sudo" and then looks for a failure phrase.
grep -Ei 'sudo.*(authentication failure|incorrect password|not in sudoers|command not allowed)' \
    "$LOG_FILE" > "$MATCH_FILE"
GREP_RESULT=$?

# grep returns 0 for matches, 1 for no matches, and 2 for an error.
if [[ $GREP_RESULT -eq 2 ]]; then
    echo "Error: grep could not process the log file."
    exit 2
fi

AUTH_FAILURES=0
NOT_SUDOERS=0
BAD_PASSWORDS=0
DENIED_COMMANDS=0
TOTAL_FINDINGS=0

echo "Sudo failure hunt: $LOG_FILE"
echo

# Read each matching log entry and assign a simple finding category.
while IFS= read -r LINE; do
    ((TOTAL_FINDINGS++))

    # Each grep command checks the current line for one specific phrase.
    # The order matters because the first matching category is used.
    if grep -qi 'not in sudoers' <<< "$LINE"; then
        CATEGORY="NOT_IN_SUDOERS"
        SEVERITY="HIGH"
        ((NOT_SUDOERS++))
    elif grep -qi 'authentication failure' <<< "$LINE"; then
        CATEGORY="AUTHENTICATION_FAILURE"
        SEVERITY="REVIEW"
        ((AUTH_FAILURES++))
    elif grep -qi 'incorrect password' <<< "$LINE"; then
        CATEGORY="INCORRECT_PASSWORD"
        SEVERITY="REVIEW"
        ((BAD_PASSWORDS++))
    else
        CATEGORY="COMMAND_NOT_ALLOWED"
        SEVERITY="HIGH"
        ((DENIED_COMMANDS++))
    fi

    echo "[$SEVERITY] $CATEGORY"
    echo "  $LINE"
    echo
done < "$MATCH_FILE"

echo "Summary: $TOTAL_FINDINGS finding(s)"
echo "  Authentication failures: $AUTH_FAILURES"
echo "  Users not in sudoers:     $NOT_SUDOERS"
echo "  Incorrect passwords:      $BAD_PASSWORDS"
echo "  Commands not allowed:     $DENIED_COMMANDS"
echo "Correlate findings with user activity before treating them as malicious."

# Exit 1 when findings exist so a monitoring or test tool can detect them.
if [[ $TOTAL_FINDINGS -gt 0 ]]; then
    exit 1
fi

exit 0
