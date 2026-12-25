#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 8 ]; then
    echo "Usage: installer_test.sh CONNECTION_HELPER CONNECTION_POLICY DNS_HISTORY DNS_POLICY BANDWIDTH_HELPER BANDWIDTH_POLICY ACTIVITY_HELPER ACTIVITY_POLICY" >&2
    exit 2
fi

connection_helper=$1
connection_policy=$2
dns_history=$3
dns_policy=$4
bandwidth_helper=$5
bandwidth_policy=$6
activity_helper=$7
activity_policy=$8
installed_bandwidth=/usr/local/libexec/netactview-bandwidth
installed_bandwidth_policy=/usr/share/polkit-1/actions/org.netactview.bandwidth.policy
installed_activity=/usr/local/libexec/netactview-activity
installed_activity_policy=/usr/share/polkit-1/actions/org.netactview.activity.policy
installed_connection=/usr/local/libexec/netactview-helper
installed_dns=/usr/local/libexec/netactview-dns-history
installed_connection_policy=/usr/share/polkit-1/actions/org.netactview.inspect.policy
installed_dns_policy=/usr/share/polkit-1/actions/org.netactview.dns-capture.policy
old_dns_capture=/usr/local/libexec/netactview-dns-capture
old_dns_attribution=/usr/local/libexec/netactview-dns-attribution
old_dns_policy=/usr/share/polkit-1/actions/org.netactview.dns-attribution.policy

for path in "$installed_connection" "$installed_dns" "$installed_connection_policy" "$installed_dns_policy" \
            "$installed_bandwidth" "$installed_bandwidth_policy" "$installed_activity" "$installed_activity_policy" \
            "$old_dns_capture" "$old_dns_attribution" "$old_dns_policy"; do
    test ! -e "$path"
done

check_status=0
"$dns_history" --check-install || check_status=$?
test "$check_status" -eq 2

if env -u PKEXEC_UID "$dns_history" --install-all 2>/tmp/netactview-install-error; then
    echo "Installer accepted an unauthenticated invocation." >&2
    exit 1
fi
grep -q "authorized with pkexec" /tmp/netactview-install-error

mkdir -p /usr/local/libexec /usr/share/polkit-1/actions
printf 'obsolete capture helper' >"$old_dns_capture"
printf 'obsolete attribution helper' >"$old_dns_attribution"
printf 'obsolete attribution policy' >"$old_dns_policy"
chmod 755 "$old_dns_capture" "$old_dns_attribution"

PKEXEC_UID=1000 "$dns_history" --install-all
"$dns_history" --check-install
cmp "$connection_helper" "$installed_connection"
cmp "$dns_history" "$installed_dns"
cmp "$connection_policy" "$installed_connection_policy"
cmp "$dns_policy" "$installed_dns_policy"
cmp "$bandwidth_helper" "$installed_bandwidth"
cmp "$bandwidth_policy" "$installed_bandwidth_policy"
cmp "$activity_helper" "$installed_activity"
cmp "$activity_policy" "$installed_activity_policy"
test "$(stat -c '%u:%g:%a' "$installed_bandwidth")" = 0:0:755
test "$(stat -c '%u:%g:%a' "$installed_bandwidth_policy")" = 0:0:644
test "$(stat -c '%u:%g:%a' "$installed_activity")" = 0:0:755
test "$(stat -c '%u:%g:%a' "$installed_activity_policy")" = 0:0:644
grep -q '<annotate key="org.freedesktop.policykit.exec.path">/usr/local/libexec/netactview-activity</annotate>' \
    "$installed_activity_policy"
grep -q '<annotate key="org.freedesktop.policykit.exec.path">/usr/local/libexec/netactview-bandwidth</annotate>' \
    "$installed_bandwidth_policy"
test "$(stat -c '%u:%g:%a' "$installed_connection")" = 0:0:755
test "$(stat -c '%u:%g:%a' "$installed_dns")" = 0:0:755
test "$(stat -c '%u:%g:%a' "$installed_connection_policy")" = 0:0:644
test "$(stat -c '%u:%g:%a' "$installed_dns_policy")" = 0:0:644
for path in "$old_dns_capture" "$old_dns_attribution" "$old_dns_policy"; do
    test ! -e "$path"
done

NETACTVIEW_TEST_SESSION=1 python3 /test-session.py "$dns_history"

printf 'X' | dd of="$installed_activity_policy" bs=1 count=1 conv=notrunc status=none
check_status=0
"$dns_history" --check-install || check_status=$?
test "$check_status" -eq 2
PKEXEC_UID=1000 "$dns_history" --install-all
"$dns_history" --check-install

rm -- "$installed_connection_policy"
ln -s /etc/passwd "$installed_connection_policy"
if PKEXEC_UID=1000 "$dns_history" --install-all 2>/tmp/netactview-install-error; then
    echo "Installer accepted a symlink policy destination." >&2
    exit 1
fi
grep -q "Refusing to replace untrusted file" /tmp/netactview-install-error
echo "Combined installer checks passed."
