#!/usr/bin/env bash
# Junior test-engineer practice: check a log export for an unredacted canary.
#
# Usage: bash log_canary_redaction_test.sh LOG LAB_TEST_MARKER
# Use a fictional marker beginning with LAB_TEST_, never a real credential.
# Inject it through a normal input in an authorized lab, then check the export.
#
# Safe example (from the repository root):
#   sample=$(mktemp)
#   printf '%s\n' 'request=42 value=[redacted]' > "$sample"
#   bash threat_hunting/log_canary_redaction_test.sh "$sample" LAB_TEST_DEMO
#   printf '%s\n' 'request=43 value=LAB_TEST_DEMO' >> "$sample"
#   bash threat_hunting/log_canary_redaction_test.sh "$sample" LAB_TEST_DEMO
#   rm -- "$sample"
#
# The first run passes; the second reports a leak without printing any log
# contents. An empty export is an error, not evidence that redaction works.
# A pass rules out only this exact, case-sensitive marker in this export.
# Check separately that the request reached the application and that the
# export covers the expected time window. Encoded or split values may be missed.
#
# Exit codes: 0 absent, 1 found, 2 bad input or scan failure.

if [[ $# -ne 2 ]]; then
    printf 'Usage: bash %s LOG LAB_TEST_MARKER\n' "${0##*/}" >&2
    exit 2
fi

log=$1
marker=$2

# A constrained format avoids accidental multi-line patterns. The prefix
# is a reminder to use synthetic data, not proof that a value is safe.
if [[ ! $marker =~ ^LAB_TEST_[A-Za-z0-9_-]+$ ]]; then
    printf '[ERROR] Use a synthetic marker such as LAB_TEST_DEMO.\n' >&2
    exit 2
fi

if [[ ! -f "$log" || ! -r "$log" || ! -s "$log" ]]; then
    printf '[ERROR] Supply a readable, nonempty regular log file.\n' >&2
    exit 2
fi

# -F searches literal text, not a regex. -a treats the input as text even
# if it contains non-text bytes (GNU grep on Linux). Redirect matches to
# /dev/null so potentially sensitive lines never appear in the report.
# Unlike -q, this form asks grep to keep reading after a match.
# Read via stdin so unusual filenames cannot become command options.
LC_ALL=C grep -Fa -- "$marker" < "$log" > /dev/null
result=$?

# grep distinguishes "not found" (1) from a command error (2 or higher).
case "$result" in
    0)
        printf '[FAIL] The synthetic marker appeared in the log.\n'
        exit 1
        ;;
    1)
        printf '[PASS] The exact synthetic marker was not found.\n'
        exit 0
        ;;
    *)
        printf '[ERROR] The log scan did not complete.\n' >&2
        exit 2
        ;;
esac
