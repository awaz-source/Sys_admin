#!/usr/bin/env bash
# Junior test-engineer practice: check timestamp ordering in a lab log export.
#
# Usage: bash log_timestamp_order_test.sh EXPORT
# Format: EPOCH_SECONDS SOURCE, separated by spaces or tabs. Blank lines and
# full-line comments beginning with # are ignored. Use unsigned timestamps
# of up to 12 digits and source labels made of letters, digits, _ or -.
#
# Safe local example (from the repository root):
#   sample=$(mktemp)
#   printf '%s\n' '1700000002 web' '1700000001 db' '1700000003 web' > "$sample"
#   bash threat_hunting/log_timestamp_order_test.sh "$sample"
#   printf '%s\n' '1700000000 web' >> "$sample"
#   bash threat_hunting/log_timestamp_order_test.sh "$sample"
#   rm -- "$sample"
#
# The first run passes: sources can interleave. The second flags a backward
# timestamp for web. Equal timestamps are allowed at one-second resolution.
# This checks one export in its original order, not clock accuracy or evidence
# of tampering. Buffering, merging and clock correction can all cause findings.
# Use only evidence you are authorized to inspect. No files are modified.
# Exit codes: 0 pass, 1 backward timestamp, 2 invalid input or read error.

if [[ $# -ne 1 || ! -f "$1" || ! -r "$1" ]]; then
    printf 'Usage: bash %s READABLE_EXPORT\n' "${0##*/}" >&2
    exit 2
fi

# Read through stdin so a filename cannot become an awk option or assignment.
# LC_ALL=C makes character ranges and numeric parsing predictable.
LC_ALL=C awk '
    NF == 0 || $1 ~ /^#/ { next }
    {
        if (NF != 2 || $1 !~ /^[0-9]+$/ || length($1) > 12 ||
            $2 !~ /^[A-Za-z0-9_-]+$/) {
            printf "[ERROR] Malformed record on line %d.\n", NR
            invalid++
            next
        }

        # Convert the timestamp to a number rather than comparing text.
        # Prefix the array key so numeric-looking source names stay distinct.
        timestamp = $1 + 0
        source = "source:" $2
        if ((source in previous) && timestamp < previous[source]) {
            printf "[FAIL] Line %d, %s: %.0f followed %.0f.\n",
                NR, $2, timestamp, previous[source]
            backwards++
        }

        # Save the last observed timestamp, not the maximum seen so far.
        previous[source] = timestamp
        checked++
    }
    END {
        if (!checked) print "[ERROR] No valid records supplied."
        printf "Summary: %d checked, %d backward, %d malformed.\n",
            checked, backwards, invalid
        if (invalid || !checked) exit 2
        if (backwards) exit 10
        print "[PASS] Timestamps did not go backward within any source."
    }
' < "$1"
result=$?

# Use a distinct internal code for findings so awk errors cannot look like
# a valid analysis that uncovered a backward timestamp.
case "$result" in
    0) exit 0 ;;
    10) exit 1 ;;
    *) exit 2 ;;
esac
