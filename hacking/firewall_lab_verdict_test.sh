#!/usr/bin/env bash
# Junior test-engineer practice: compare recorded firewall lab observations
# against the expected decisions. This script does not send traffic or change
# firewall settings. Use observations from systems you are authorized to test.
#
# Usage: bash firewall_lab_verdict_test.sh CASE_FILE
# Format: CASE_ID EXPECTED OBSERVED, separated by spaces or tabs.
# EXPECTED: allow or deny. OBSERVED: allow, deny, or inconclusive.
# Blank lines and full-line comments beginning with # are ignored.
#
# Safe local example (from the repository root):
#   sample=$(mktemp)
#   printf '%s\n' 'HTTPS-APPROVED allow allow' 'ICMP-01 deny inconclusive' > "$sample"
#   bash hacking/firewall_lab_verdict_test.sh "$sample"
#   rm -- "$sample"
#
# The example exits 2: a timeout alone does not prove a firewall denied
# traffic. Record deny only when corroborated by lab evidence, such as
# a matching firewall log. This script trusts the recorded observations.
#
# Exit codes: 0 all pass; 1 mismatch; 2 malformed or inconclusive evidence.
# Exit 2 takes priority if the file contains both mismatches and errors.

if [[ $# -ne 1 || ! -f "$1" || ! -r "$1" ]]; then
    printf 'Usage: bash %s READABLE_CASE_FILE\n' "${0##*/}" >&2
    exit 2
fi

# Read through stdin so a filename cannot become an awk option. LC_ALL=C
# keeps the allowed ID characters predictable across system locales.
LC_ALL=C awk '
    NF == 0 || $1 ~ /^#/ { next }
    {
        # NR is the physical line number, including comments and blanks.
        # Reject duplicates so repeated rows cannot inflate the pass count.
        if (NF != 3 || $1 !~ /^[A-Za-z][A-Za-z0-9_-]*$/ ||
            $2 !~ /^(allow|deny)$/ || $3 !~ /^(allow|deny|inconclusive)$/) {
            printf "[ERROR] Invalid case on line %d.\n", NR
            errors++
            next
        }
        if ($1 in seen) {
            printf "[ERROR] Duplicate case ID on line %d: %s.\n", NR, $1
            errors++
            next
        }
        seen[$1] = 1

        if ($3 == "inconclusive") {
            printf "[ERROR] %s: gather more evidence.\n", $1
            errors++
        } else if ($2 == $3) {
            printf "[PASS] %s: observed %s as expected.\n", $1, $3
            passed++
        } else {
            printf "[FAIL] %s: expected %s, observed %s.\n", $1, $2, $3
            failed++
        }
    }
    END {
        if (NR == 0 || passed + failed + errors == 0) {
            print "[ERROR] No cases supplied."
            exit 2
        }
        printf "Summary: %d passed, %d failed, %d errors.\n", passed, failed, errors
        if (errors) exit 2
        if (failed) exit 10
    }
' < "$1"
result=$?

# Reserve an internal code for mismatches, because awk itself can fail.
case "$result" in
    0) exit 0 ;;
    10) exit 1 ;;
    *) exit 2 ;;
esac
