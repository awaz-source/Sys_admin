#!/usr/bin/env bash

# Sensitive Web Path Test
# -----------------------
# Checks a small fixed list of files that should not be publicly downloadable.
# The response body is discarded; only the HTTP status code is evaluated.
#
# This is a defensive test, not a brute-force content discovery scanner.
# Use it only against a web application you own or are authorized to test.
#
# Usage:
#   ./sensitive_web_path_test.sh <http-or-https-url>
#
# Safe local example:
#   mkdir -p /tmp/web-path-lab
#   echo 'LAB_ONLY=true' > /tmp/web-path-lab/.env
#   python3 -m http.server 8000 --directory /tmp/web-path-lab
#   ./sensitive_web_path_test.sh http://127.0.0.1:8000
#
# Exit codes: 0 = no exposed paths, 1 = exposure found, 2 = test error.

set -u

# Exactly one argument is needed: the base URL of the authorized target.
if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <http-or-https-url>"
    exit 2
fi

TARGET="${1%/}"  # Remove one trailing slash to avoid URLs containing //.

# Limit the URL to HTTP and HTTPS. curl supports other protocols that are not
# needed for this web test, so they are rejected.
if [[ ! "$TARGET" =~ ^https?:// ]]; then
    echo "Error: URL must begin with http:// or https://"
    exit 2
fi

if ! command -v curl >/dev/null 2>&1; then
    echo "Error: curl is required but is not installed."
    exit 2
fi

# Bash arrays store multiple values under one variable name.
# This short list covers common accidental web-server exposures.
PATHS=(
    "/.env"
    "/.git/HEAD"
    "/config.php.bak"
    "/backup.zip"
    "/database.sql"
    "/phpinfo.php"
    "/server-status"
    "/.DS_Store"
)

EXPOSED_COUNT=0
PROTECTED_COUNT=0
MISSING_COUNT=0
REVIEW_COUNT=0
ERROR_COUNT=0

echo "Authorized sensitive-path test for: $TARGET"
echo

# "${PATHS[@]}" expands to each array item while preserving each value.
for PATH_TO_TEST in "${PATHS[@]}"; do
    # --output /dev/null throws away the response body.
    # --write-out prints only the status code, such as 200 or 404.
    # --range 0-0 asks for only the first byte when the server supports ranges.
    STATUS=$(curl --silent --show-error \
        --connect-timeout 5 --max-time 10 \
        --range 0-0 --output /dev/null --write-out '%{http_code}' \
        "$TARGET$PATH_TO_TEST")
    CURL_RESULT=$?

    if [[ $CURL_RESULT -ne 0 ]]; then
        printf '[ERROR]     HTTP %s  %s\n' "$STATUS" "$PATH_TO_TEST"
        ((ERROR_COUNT++))
        continue
    fi

    # case is useful when one variable can have several expected patterns.
    case "$STATUS" in
        200|206)
            printf '[EXPOSED]   HTTP %s  %s\n' "$STATUS" "$PATH_TO_TEST"
            ((EXPOSED_COUNT++))
            ;;
        401|403)
            printf '[PROTECTED] HTTP %s  %s\n' "$STATUS" "$PATH_TO_TEST"
            ((PROTECTED_COUNT++))
            ;;
        404|410)
            printf '[MISSING]   HTTP %s  %s\n' "$STATUS" "$PATH_TO_TEST"
            ((MISSING_COUNT++))
            ;;
        301|302|307|308)
            printf '[REVIEW]    HTTP %s  %s (redirected)\n' "$STATUS" "$PATH_TO_TEST"
            ((REVIEW_COUNT++))
            ;;
        *)
            printf '[REVIEW]    HTTP %s  %s (unexpected status)\n' "$STATUS" "$PATH_TO_TEST"
            ((REVIEW_COUNT++))
            ;;
    esac
done

echo
echo "Summary: $EXPOSED_COUNT exposed, $PROTECTED_COUNT protected, "\
"$MISSING_COUNT missing, $REVIEW_COUNT review, $ERROR_COUNT errors"
echo "Confirm findings manually; custom error pages can return HTTP 200."

# Operational errors take priority because they mean the test was incomplete.
if [[ $ERROR_COUNT -gt 0 ]]; then
    exit 2
elif [[ $EXPOSED_COUNT -gt 0 ]]; then
    exit 1
fi

exit 0
