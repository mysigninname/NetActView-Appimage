#!/usr/bin/env bash
set -euo pipefail

if [[ $(id -u) == 0 ]]; then
    echo "Run the GUI smoke test as an unprivileged user." >&2
    exit 1
fi
export LC_ALL=C
image=$(realpath "${1:?Usage: smoke-appimage.sh IMAGE}")
tmp=$(mktemp -d)
weston_pid=
app_pid=
cleanup() {
    result=$?
    if [[ -n $app_pid ]]; then kill "$app_pid" 2>/dev/null || true; wait "$app_pid" 2>/dev/null || true; fi
    if [[ -n $weston_pid ]]; then kill "$weston_pid" 2>/dev/null || true; wait "$weston_pid" 2>/dev/null || true; fi
    if (( result != 0 )); then
        for log in "$tmp"/*.log; do
            if [[ -f $log ]]; then echo "=== $log ==="; cat "$log"; fi
        done
    fi
    rm -r -- "$tmp"
    exit "$result"
}
trap cleanup EXIT

(
    cd "$tmp"
    "$image" --appimage-extract >"$tmp/extract.log" 2>&1
    version=$(cat squashfs-root/VERSION)
    if [[ -n ${2:-} && $version != "$2" ]]; then
        echo "Unexpected AppImage version: $version" >&2
        exit 1
    fi
    grep -Fxq "X-AppImage-Version=$version" squashfs-root/netactview-qt.desktop
    [[ $(grep -c '^X-AppImage-Version=' squashfs-root/netactview-qt.desktop) -eq 1 ]]
    [[ -x squashfs-root/shared/libexec/netactview-dns-history ]]
    grep -aq 'org.netactview.bandwidth' squashfs-root/shared/libexec/netactview-dns-history
    for license in COPYING licenses/README licenses/nethogs/COPYING licenses/libpcap/LICENSE \
                   licenses/sharun/LICENSE licenses/uruntime/LICENSE; do
        [[ -s "squashfs-root/$license" ]]
    done
    find squashfs-root/licenses/debian -path '*/libqt6core*/copyright' -print | grep 'libqt6core' >/dev/null
    find squashfs-root/licenses/debian -path '*/libbpf*/copyright' -print | grep 'libbpf' >/dev/null
    for library in libssl.so.3 libcrypto.so.3; do
        [[ -s "squashfs-root/shared/lib/$library" ]]
    done
    for library in libwayland-client.so.0 libwayland-cursor.so.0 libwayland-egl.so.1; do
        [[ ! -e "squashfs-root/shared/lib/$library" ]]
    done
)

"$image" --appimage-extract-and-run --check-tls

xvfb-run -a bash -c '
    set -euo pipefail
    QT_QPA_PLATFORM=xcb QT_DEBUG_PLUGINS=1 "$1" --appimage-extract-and-run >"$2" 2>&1 &
    pid=$!
    trap '\''kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true'\'' EXIT
    for i in {1..100}; do
        kill -0 "$pid"
        if xdotool search --onlyvisible --name "^Net Activity Viewer$" >/dev/null 2>&1; then
            grep -Eq "loaded library.*libqxcb\\.so|libqxcb\\.so.*loaded library" "$2"
            exit 0
        fi
        sleep .2
    done
    exit 1
' _ "$image" "$tmp/x11.log"

mkdir "$tmp/runtime"
chmod 700 "$tmp/runtime"
export XDG_RUNTIME_DIR="$tmp/runtime"
weston --backend=headless-backend.so --socket=netactview-test --idle-time=0 --log="$tmp/weston.log" &
weston_pid=$!
for i in {1..100}; do
    kill -0 "$weston_pid"
    [[ -S $XDG_RUNTIME_DIR/netactview-test ]] && break
    sleep .2
done
[[ -S $XDG_RUNTIME_DIR/netactview-test ]]
WAYLAND_DISPLAY=netactview-test QT_QPA_PLATFORM=wayland QT_DEBUG_PLUGINS=1 WAYLAND_DEBUG=client \
    "$image" --appimage-extract-and-run >"$tmp/wayland.log" 2>&1 &
app_pid=$!
for i in {1..100}; do
    kill -0 "$app_pid"
    if grep -Eq 'loaded library.*libqwayland-generic\.so|libqwayland-generic\.so.*loaded library' "$tmp/wayland.log" &&
       grep -q 'xdg_surface.*get_toplevel' "$tmp/wayland.log" &&
       grep -q 'xdg_toplevel.*set_title("Net Activity Viewer")' "$tmp/wayland.log" &&
       grep -q 'wl_surface.*commit' "$tmp/wayland.log"; then
        echo "AppImage started and created windows on X11 and Wayland."
        exit 0
    fi
    sleep .2
done
exit 1
