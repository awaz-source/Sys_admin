#!/usr/bin/env bash
# Junior test-engineer practice: check that every security requirement has
# a recorded test mapping before a lab release. No live systems are contacted.
#
# Usage: bash security_test_coverage_check.sh REQUIREMENTS MAPPINGS
# REQUIREMENTS: one ID per line. MAPPINGS: one "requirement-ID test-ID" pair
# per line. IDs start with a letter and can contain digits, "_" or "-".
# Blank lines and full-line comments starting with # are ignored.
#
# Safe local example (from the repository root):
#   lab=$(mktemp -d)
#   printf '%s\n' SEC-01 SEC-02 > "$lab/requirements"
#   printf '%s\n' 'SEC-01 TC-01' > "$lab/mappings"
#   bash hacking/security_test_coverage_check.sh "$lab/requirements" "$lab/mappings"
#   # SEC-02 is uncovered. Add 'SEC-02 TC-02' and run again to pass.
#   rm -- "$lab/requirements" "$lab/mappings"
#   rmdir -- "$lab"
#
# A mapping is only a pointer; this check does not prove the test exists,
# ran, passed, or adequately exercises the requirement.
# Exit codes: 0 complete coverage, 1 gaps, 2 invalid input or read error.

if [[ $# -ne 2 ]]; then
    printf 'Usage: bash %s REQUIREMENTS MAPPINGS\n' "${0##*/}" >&2
    exit 2
fi

# Prefix relative paths so awk cannot mistake filenames for options,
# standard input ("-"), or variable assignments ("name=value").
requirements=$1
mappings=$2
[[ $requirements = /* ]] || requirements="./$requirements"
[[ $mappings = /* ]] || mappings="./$mappings"

for file in "$requirements" "$mappings"; do
    if [[ ! -f "$file" || ! -r "$file" ]]; then
        printf '[ERROR] Cannot read regular input file: %s\n' "$file" >&2
        exit 2
    fi
done

# Pass phase markers instead of relying on FNR == NR, which is ambiguous
# when the first file is empty. awk processes the two inputs in order.
# LC_ALL=C makes the ID character ranges predictable.
LC_ALL=C awk '
    NF == 0 || $1 ~ /^#/ { next }
    {
        id = $1
        valid_id = "^[A-Za-z][A-Za-z0-9_-]*$"
        if (id !~ valid_id ||
            (phase == 1 && (NF != 1 || id in required)) ||
            (phase == 2 && (NF != 2 || $2 !~ valid_id))) {
            printf "[ERROR] Invalid or duplicate entry in input %d, line %d.\n", phase, FNR
            invalid = 1
            next
        }

        if (phase == 1) {
            required[id] = 1
            order[++count] = id  # Keep report order the same as input order.
        } else if (!(id in required)) {
            printf "[ERROR] Mapping line %d refers to unknown requirement %s.\n", FNR, id
            invalid = 1
        } else {
            covered[id] = 1  # Multiple tests may cover one requirement.
        }
    }
    END {
        if (invalid || count == 0) {
            if (count == 0) print "[ERROR] No requirements supplied."
            exit 2
        }
        for (i = 1; i <= count; i++) {
            id = order[i]
            if (!(id in covered)) {
                printf "[GAP] No test mapping for %s.\n", id
                gaps++
            }
        }
        if (gaps) exit 10
        printf "[PASS] All %d requirements have test mappings.\n", count
    }
' phase=1 "$requirements" phase=2 "$mappings"
result=$?

# Use an internal status of 10 for gaps so an awk error (often 1 or 2)
# is not mistaken for a successful analysis with missing coverage.
case "$result" in
    0) exit 0 ;;
    10) exit 1 ;;
    *) exit 2 ;;
esac
