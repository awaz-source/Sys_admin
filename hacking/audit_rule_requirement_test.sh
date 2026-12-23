#!/usr/bin/env bash

# Audit Rule Requirement Test
#
# Purpose:
#   Compare a Linux auditd rules file with a small requirements file. This gives
#   junior test engineers practice connecting requirement IDs to test results.
#   The script reads configuration only; it does not load or change audit rules.
#
# Usage:
#   ./audit_rule_requirement_test.sh AUDIT_RULES REQUIREMENTS
#
# Requirements file format:
#   REQUIREMENT_ID|required fixed text
#
# Safe lab example:
#   echo '-w /etc/passwd -p wa -k identity' > /tmp/lab-audit.rules
#   echo 'AU-IDENTITY-1|-w /etc/passwd -p wa -k identity' \
#       > /tmp/lab-requirements.txt
#   ./audit_rule_requirement_test.sh \
#       /tmp/lab-audit.rules /tmp/lab-requirements.txt
#
# Add a requirement for /etc/shadow to demonstrate a controlled failed test.
# Use this only with configurations you own or are authorized to assess.

show_usage() {
    echo "Usage: $0 AUDIT_RULES REQUIREMENTS"
    echo "Example: $0 audit.rules audit-requirements.txt"
}

if [[ $# -ne 2 ]]; then
    show_usage
    exit 2
fi

AUDIT_RULES="$1"
REQUIREMENTS="$2"

# Both files must exist and be readable. These are setup checks, so invalid
# inputs return exit 2 instead of being counted as failed requirements.
if [[ ! -f "$AUDIT_RULES" || ! -r "$AUDIT_RULES" ]]; then
    echo "Error: cannot read audit rules file: $AUDIT_RULES"
    exit 2
fi

if [[ ! -f "$REQUIREMENTS" || ! -r "$REQUIREMENTS" ]]; then
    echo "Error: cannot read requirements file: $REQUIREMENTS"
    exit 2
fi

if [[ ! -s "$REQUIREMENTS" ]]; then
    echo "Error: requirements file is empty."
    exit 2
fi

if ! command -v grep >/dev/null 2>&1; then
    echo "Error: grep is required but was not found."
    exit 2
fi

PASS_COUNT=0
FAIL_COUNT=0
TEST_COUNT=0
LINE_NUMBER=0

echo "Audit rule requirement test"
echo "Rules file:        $AUDIT_RULES"
echo "Requirements file: $REQUIREMENTS"
echo

# IFS='|' splits each requirement into an ID and required rule text. EXTRA
# detects accidental additional separators so malformed tests are not hidden.
while IFS='|' read -r REQUIREMENT_ID RULE_TEXT EXTRA || \
      [[ -n "${REQUIREMENT_ID:-}" ]]; do
    LINE_NUMBER=$((LINE_NUMBER + 1))

    # Blank lines and comment lines beginning with # are ignored.
    if [[ -z "$REQUIREMENT_ID" || "$REQUIREMENT_ID" == \#* ]]; then
        continue
    fi

    if [[ -z "$RULE_TEXT" || -n "$EXTRA" ]]; then
        echo "Error: malformed requirement on line $LINE_NUMBER."
        exit 2
    fi

    TEST_COUNT=$((TEST_COUNT + 1))

    # -F treats the rule as fixed text instead of a regular expression.
    # -q hides matching output because the exit status is the test result.
    # -- prevents a rule beginning with -w or -a from becoming a grep option.
    grep -Fq -- "$RULE_TEXT" "$AUDIT_RULES"
    RESULT=$?

    if [[ $RESULT -eq 0 ]]; then
        printf '[PASS] %s\n' "$REQUIREMENT_ID"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        printf '[FAIL] %s missing: %s\n' "$REQUIREMENT_ID" "$RULE_TEXT"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
done < "$REQUIREMENTS"

if [[ $TEST_COUNT -eq 0 ]]; then
    echo "Error: requirements file contained no test cases."
    exit 2
fi

echo
echo "Summary: $PASS_COUNT passed, $FAIL_COUNT failed"
echo "Limitation: text matching does not prove auditd loaded or enforced the rule."

# Exit 1 lets a test procedure or CI job detect unmet requirements.
if [[ $FAIL_COUNT -gt 0 ]]; then
    exit 1
fi

exit 0
