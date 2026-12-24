#!/usr/bin/env bash
# Transfer event order test (junior test-engineer practice)
#
# Usage: bash transfer_event_order_test.sh EVENTS
#
# Fictional requirement TR-01: each transfer must record RECEIVED, then
# VALIDATED, then DELIVERED. Different transfer IDs may be interleaved.
# This checks exported evidence, not a live system. Use only logs you are
# authorized to inspect; the script makes no network requests or changes.
#
# Safe lab example (from the repository root):
#   fixture=$(mktemp)
#   printf '%s\n' 'job1 RECEIVED' 'job1 VALIDATED' 'job1 DELIVERED' > "$fixture"
#   bash threat_hunting/transfer_event_order_test.sh "$fixture"
#   rm -- "$fixture"
# To see a failure, omit the VALIDATED row before running the test.
#
# Input: two whitespace-separated fields: transfer ID and event. IDs contain
# letters, digits, underscores, or hyphens. Blank lines are ignored.
# Exit codes: 0 = pass, 1 = ordering or completion failure, 2 = input error.
# Supply a complete, ordered export. Missing log records can look like a
# workflow failure, and a passing log does not prove validation occurred.

if [[ $# -ne 1 ]]; then
    printf 'Usage: bash %s EVENTS\n' "${0##*/}" >&2
    exit 2
fi

events=$1
if [[ ! -f "$events" || ! -r "$events" ]]; then
    printf '[ERROR] Expected a readable regular event file.\n' >&2
    exit 2
fi

# Read through standard input so the filename is never treated as an awk
# option or variable assignment. LC_ALL=C makes the ID character ranges stable.
LC_ALL=C awk '
    BEGIN {
        # Each position is the next event expected in the workflow.
        expected[1] = "RECEIVED"
        expected[2] = "VALIDATED"
        expected[3] = "DELIVERED"
    }

    NF == 0 { next }

    NF != 2 || $1 !~ /^[A-Za-z0-9_-]+$/ ||
        $2 !~ /^(RECEIVED|VALIDATED|DELIVERED)$/ {
        printf "[ERROR] Invalid record on line %d.\n", NR
        invalid = 1
        next
    }

    {
        # Use a separate progress counter for each ID. The prefix keeps
        # numeric-looking identifiers as distinct text keys.
        id = "id:" $1
        if (!(id in progress)) {
            ids[++count] = id
            progress[id] = 0
        }

        step = progress[id] + 1
        if (step > 3 || $2 != expected[step]) {
            wanted = (step > 3 ? "no further event" : expected[step])
            printf "[FAIL] TR-01 line %d, %s: expected %s, got %s.\n",
                NR, $1, wanted, $2
            failed = 1
        } else {
            progress[id]++
        }
    }

    END {
        # Invalid evidence takes priority over a workflow verdict.
        if (invalid || count == 0) {
            if (count == 0) print "[ERROR] No usable transfer records."
            exit 2
        }

        for (i = 1; i <= count; i++) {
            id = ids[i]
            if (progress[id] < 3) {
                printf "[FAIL] TR-01 %s: incomplete; next expected %s.\n",
                    substr(id, 4), expected[progress[id] + 1]
                failed = 1
            }
        }

        if (failed) exit 1
        printf "[PASS] TR-01: %d transfer(s) completed in order.\n", count
    }
' < "$events"
result=$?

# Preserve the test verdict; treat other interpreter failures as input errors.
case "$result" in
    0|1|2) exit "$result" ;;
    *) exit 2 ;;
esac
