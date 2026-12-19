#!/usr/bin/env bash
set -euo pipefail

# Run only in a disposable container: this tests the real system install paths.
helper=${1:?Usage: installer_test.sh HELPER POLICY}
policy=${2:?Usage: installer_test.sh HELPER POLICY}
destination=/usr/local/libexec/netactview-helper
installed_policy=/usr/share/polkit-1/actions/org.netactview.inspect.policy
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
    echo "Installer accepted a symlink destination" >&2
    exit 1
fi
grep -q "Refusing to replace untrusted file" /tmp/netactview-install-error
echo "Installer checks passed."
