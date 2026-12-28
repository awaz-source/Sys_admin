#!/usr/bin/env bash
# Defensive configuration test: verify restrictions on one exact mountpoint.
#
# Usage: bash mount_option_expectation_test.sh MOUNTPOINT [LAB_OPTIONS_FILE]
# On Linux, omit LAB_OPTIONS_FILE to query the current mount namespace.
# Supply a file containing one comma-separated option list for offline practice.
#
# Safe lab example (from the repository root):
#   fixture=$(mktemp)
#   printf '%s\n' 'rw,nosuid,nodev,noexec' > "$fixture"
#   bash hacking/mount_option_expectation_test.sh /lab "$fixture"
#   rm -- "$fixture"
#
# This example passes. Remove noexec from the fixture to see a failure.
# Run only on systems or evidence you are authorized to inspect.
# The script never mounts anything or changes settings. A PASS checks the
# listed flags only, not submounts, other namespaces, or overall isolation.
# Exit codes: 0 all flags present, 1 missing flag, 2 setup or query error.

if [[ $# -lt 1 || $# -gt 2 || "$1" != /* ]]; then
    printf 'Usage: bash %s ABSOLUTE_MOUNTPOINT [LAB_OPTIONS_FILE]\n' "${0##*/}" >&2
    exit 2
fi

mountpoint=$1

if [[ $# -eq 2 ]]; then
    # Require regular files so an accidental pipe or device is not read.
    if [[ ! -f "$2" || ! -r "$2" ]]; then
        printf '[ERROR] Supply a readable regular fixture file.\n' >&2
        exit 2
    fi
    options=$(cat -- "$2")
    result=$?
else
    # --mountpoint requires an exact mountpoint. --target could silently
    # select the containing filesystem when the requested mount is absent.
    # --noheadings omits the header; --output selects just the option list.
    options=$(findmnt --noheadings --output VFS-OPTIONS --mountpoint "$mountpoint")
    result=$?
fi

# A missing or ambiguous result is not a failed policy test. For this
# exercise, accept one nonempty record containing only comma-delimited tokens.
if [[ $result -ne 0 || ! $options =~ ^[^,[:space:]]+(,[^,[:space:]]+)*$ ]]; then
    printf '[ERROR] Expected one nonempty mount-option list.\n' >&2
    exit 2
fi

# Add a comma on each end so a match must cover a whole option, not a
# substring. Quoting the middle of the Bash pattern makes it literal.
failed=0
for flag in nosuid nodev noexec; do
    if [[ ",$options," == *",$flag,"* ]]; then
        printf '[PASS] %s is present.\n' "$flag"
    else
        printf '[FAIL] %s is missing.\n' "$flag"
        failed=1
    fi
done

# Return failure if any one of the required options was missing.
exit "$failed"
