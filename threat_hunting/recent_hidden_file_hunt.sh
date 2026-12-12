#!/usr/bin/env bash

# Recent Hidden File Hunt
# -----------------------
# Searches a directory for hidden files changed within a selected number of days.
# On Linux, a filename beginning with a dot is hidden from a normal "ls" command.
# Hidden files are often legitimate, but attackers may also use them to hide tools.
#
# Usage:
#   ./recent_hidden_file_hunt.sh <directory> [days]
#
# Safe lab example:
#   mkdir -p /tmp/hidden-file-lab
#   echo "notes" > /tmp/hidden-file-lab/.notes.txt
#   echo '#!/bin/bash' > /tmp/hidden-file-lab/.lab-tool.sh
#   chmod +x /tmp/hidden-file-lab/.lab-tool.sh
#   ./recent_hidden_file_hunt.sh /tmp/hidden-file-lab 7
#
# Use this only on systems you own or are authorized to investigate.
# Exit codes: 0 = no files found, 1 = files need review, 2 = script error.

set -u

# One argument is required. The second argument is optional.
if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "Usage: $0 <directory> [days]"
    exit 2
fi

SCAN_DIRECTORY="$1"
DAYS="${2:-7}"       # ${2:-7} means use 7 when argument 2 is missing.

# Confirm that the scan target exists and is a directory.
if [[ ! -d "$SCAN_DIRECTORY" ]]; then
    echo "Error: directory does not exist: $SCAN_DIRECTORY"
    exit 2
fi

# Accept positive whole numbers only. Values such as -1 or 2.5 are rejected.
if [[ ! "$DAYS" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: days must be a positive whole number."
    exit 2
fi

# Check for the external commands used later in the script.
for COMMAND in awk find stat sha256sum mktemp; do
    if ! command -v "$COMMAND" >/dev/null 2>&1; then
        echo "Error: required command is missing: $COMMAND"
        exit 2
    fi
done

# Store find results in a temporary file. mktemp creates a unique safe filename.
RESULT_FILE=$(mktemp)
trap 'rm -f "$RESULT_FILE"' EXIT

# -type f selects regular files.
# -name '.*' selects names beginning with a dot.
# -mtime -N selects files modified fewer than N days ago.
# -print0 separates results with a null byte, so spaces in filenames are safe.
if ! find "$SCAN_DIRECTORY" -type f -name '.*' -mtime "-$DAYS" -print0 \
    > "$RESULT_FILE"; then
    echo "Error: find could not completely scan the directory. Try sudo if authorized."
    exit 2
fi

FOUND_COUNT=0

echo "Recent hidden-file hunt"
echo "Directory: $SCAN_DIRECTORY"
echo "Time window: last $DAYS day(s)"
echo

# read -d '' reads each null-separated filename produced by find.
while IFS= read -r -d '' FILE; do
    ((FOUND_COUNT++))

    # Executable hidden files deserve more attention than ordinary data files.
    # This does not prove a file is malicious; it only sets a review priority.
    if [[ -x "$FILE" ]]; then
        SEVERITY="HIGH"
        REASON="hidden executable"
    else
        SEVERITY="REVIEW"
        REASON="recent hidden file"
    fi

    # stat collects useful file metadata without opening or executing the file.
    OWNER=$(stat -c '%U' "$FILE")
    PERMISSIONS=$(stat -c '%A' "$FILE")
    MODIFIED=$(stat -c '%y' "$FILE")

    # A SHA-256 hash can be compared with other hosts or threat intelligence.
    # awk prints only the first field, which is the hash value.
    HASH=$(sha256sum "$FILE" | awk '{print $1}')

    echo "[$SEVERITY] $FILE"
    echo "  Reason:      $REASON"
    echo "  Owner:       $OWNER"
    echo "  Permissions: $PERMISSIONS"
    echo "  Modified:    $MODIFIED"
    echo "  SHA-256:     $HASH"
    echo
done < "$RESULT_FILE"

echo "Summary: $FOUND_COUNT hidden file(s) require review."
echo "Remember: configuration files such as .bashrc are commonly legitimate."

# Exit 1 when candidates are found so another tool can notice the result.
if [[ $FOUND_COUNT -gt 0 ]]; then
    exit 1
fi

exit 0
