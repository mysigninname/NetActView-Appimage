#!/usr/bin/env bash
set -euo pipefail

# Run only in a disposable container: this tests the real system install paths.
if [ "$#" -lt 2 ] || [ $(( $# % 2 )) -ne 0 ]; then
    echo "Usage: installer_test.sh HELPER POLICY [HELPER POLICY ...]" >&2
    exit 2
fi

while [ "$#" -gt 0 ]; do
    helper=$1
    policy=$2
    shift 2
    helper_name=$(basename "$helper")
    policy_name=$(basename "$policy")
    destination="/usr/local/libexec/$helper_name"
    installed_policy="/usr/share/polkit-1/actions/$policy_name"
    test ! -e "$destination"
    test ! -e "$installed_policy"
    PKEXEC_UID=1000 "$helper" --install
    cmp "$helper" "$destination"
    cmp "$policy" "$installed_policy"
    test "$(stat -c '%u:%g:%a' "$destination")" = 0:0:755
    test "$(stat -c '%u:%g:%a' "$installed_policy")" = 0:0:644
    rm "$installed_policy"
    ln -s /etc/passwd "$installed_policy"
    if PKEXEC_UID=1000 "$helper" --install 2>/tmp/netactview-install-error; then
        echo "Installer accepted a symlink destination: $installed_policy" >&2
        exit 1
    fi
    grep -q "Refusing to replace untrusted file" /tmp/netactview-install-error
    rm "$installed_policy"
done
echo "Installer checks passed."
