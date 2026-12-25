#!/usr/bin/env bash
# Junior test-engineer exercise: verify a file-size acceptance requirement.
#
# Usage: bash transfer_size_limit_test.sh FILE MAX_BYTES EXPECTED
# EXPECTED is "allow" or "deny". The limit is inclusive.
#
# Safe lab example (from the repository root):
#   sample=$(mktemp)
#   printf '%s' '1234' > "$sample"
#   bash hacking/transfer_size_limit_test.sh "$sample" 4 allow
#   bash hacking/transfer_size_limit_test.sh "$sample" 3 deny
#   rm -- "$sample"
#
# Both cases should pass: the first is exactly on the boundary, and the
# second is one byte over. Change "deny" to "allow" to see a failed test.
#
# This checks a local file against a reference rule. It does not upload,
# modify, or print the file contents, nor does it test a live application's
# enforcement. Use stable lab files: a file can change after measurement.
# Exit codes: 0 expected decision, 1 mismatch, 2 setup or measurement error.

usage() {
    printf 'Usage: bash %s FILE MAX_BYTES allow|deny\n' "${0##*/}" >&2
}

if [[ $# -ne 3 ]]; then
    usage
    exit 2
fi

file=$1
limit=$2
expected=$3

# Limit the input to nine digits so the arithmetic is always in range.
if [[ ! $limit =~ ^[0-9]{1,9}$ ]]; then
    printf '[ERROR] MAX_BYTES must contain 1 to 9 decimal digits.\n' >&2
    exit 2
fi

if [[ $expected != allow && $expected != deny ]]; then
    usage
    exit 2
fi

# A regular file avoids trying to measure a directory, device, or pipe.
if [[ ! -f "$file" ]]; then
    printf '[ERROR] FILE must point to a regular file.\n' >&2
    exit 2
fi

# GNU stat (Linux) reports the logical size in bytes with %s. -L follows
# symlinks, so we measure the same target that the -f check tested.
# -- ends the options; a filename beginning with "-" is still a filename.
bytes=$(stat -L -c '%s' -- "$file")
result=$?
if [[ $result -ne 0 || ! $bytes =~ ^[0-9]+$ ]]; then
    printf '[ERROR] Could not measure the file.\n' >&2
    exit 2
fi

# 10# explicitly selects decimal so a limit such as 008 works as expected.
if (( bytes <= 10#$limit )); then
    actual=allow
else
    actual=deny
fi

# In a negative test, a denial can be the correct result and earn a PASS.
printf 'Observed: %s bytes; limit: %s; expected: %s; actual: %s\n' \
    "$bytes" "$limit" "$expected" "$actual"

if [[ $actual == "$expected" ]]; then
    printf '[PASS] The decision matched the expectation.\n'
    exit 0
fi

printf '[FAIL] The decision did not match the expectation.\n'
exit 1
