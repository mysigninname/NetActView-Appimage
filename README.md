# NetactView

NetactView displays Linux TCP and UDP connections and associated process
details. The Qt 6 application supports native Wayland and X11 without the
legacy GNOME 2 or GTK dependencies.

For an in-app guide, choose **Help > Contents** (F1). The Help menu also
links directly to feature guides and an About page.

## Contents

- [Brief activity alerts](#brief-activity-alerts)
- [Security overview](#security-overview)
- [AppImage](#appimage)
- [Privileged helpers and process details](#privileged-helpers-and-optional-process-details)
- [Process Bandwidth](#optional-process-bandwidth-monitoring)
- [DNS History](#optional-dns-history-capture)
- [Build and test](#build-and-test)
- [Acknowledgements and third-party code](#acknowledgements-and-third-party-code)
- [Legacy source](#legacy-source)

## Overview

The interface includes IPv4 and IPv6 monitoring, filtering and sorting,
configurable columns, connection highlighting and closed-connection tracking,
network byte totals and rates, clipboard copying, text and CSV export, and
persistent settings. Reverse DNS is opt-in. CSV fields that could be
interpreted as spreadsheet formulas are prefixed with an apostrophe. Connection
and process visibility depends on Linux permissions and namespaces. The GUI
refuses to run as root.

Connections reads periodic TCP and UDP socket snapshots, then looks up process
details for matching socket owners. Sockets that open and close between
refreshes may not appear, and a process may exit before its details can be
read. ICMP is not included in this snapshot. The optional
**Brief activity alerts** monitor in Connections can observe activity between
snapshots; see [Brief activity alerts](#brief-activity-alerts).
Right-click a Connections row and choose **Process details** to inspect live
`/proc` information. The snapshot PID may have been reused; live details are
not proof that the displayed process owned the socket.

Enable **Edit > Resolve host names** to perform reverse DNS lookups and show
the Remote Host column. Lookups contact the configured resolver; the optional
Local Host column can be enabled under **View > Columns**.

The Socket column shows the kernel socket inode, which can distinguish open
sockets but may be reused after a socket closes. It does not indicate traffic.
**Sent to IP** and **Received from IP** show current observed rates for the
row's process and remote address across all its sockets and ports. Rows sharing
both repeat the same rates. A red dot indicates sent activity, a green dot
received activity, a gray dot a reported zero, and a dash an unavailable rate.
Rates automatically scale from bytes/s to kB/s, MB/s and larger units using
1024-byte steps. Start Process Bandwidth to
collect rates on its selected interface. Rates include IP headers and
retransmissions; incomplete capture or attribution means zero does not prove
there was no traffic.

DNS History is opt-in and captures plaintext UDP/TCP port 53 traffic only on a
user-selected interface. The DNS History and Process Bandwidth interface lists
refresh while their respective monitors are stopped, so newly connected interfaces
can be selected without restarting. The GUI never
requests root privileges directly.
Capture is kept in memory (4096 rows), and encrypted DNS cannot be decrypted.
Use Clear or Export explicitly; DNS history is not saved automatically.
In DNS History, right-click a row to copy the selected rows or the clicked
column's values for those rows.

Right-click a public IP address in Connections, a remote-address row in
Process Bandwidth, or an IP answer in DNS History and choose **WHOIS lookup...**.
The in-app dialog shows the network registration and any published contacts.
The lookup uses HTTPS (RDAP), sends only the selected IP to the registry,
and does not require privileged helpers. Registration does not identify the
specific service using an address or indicate whether its traffic is safe.

Process Bandwidth is a NetHogs-style view of which programs are sending and
receiving data. It counts traffic per socket in the kernel with eBPF, is opt-in,
and shows per-process sent and received rates and session totals; see
[Optional Process Bandwidth monitoring](#optional-process-bandwidth-monitoring).

The color scheme follows the desktop appearance portal when available, with
a KDE color-configuration fallback. **View > Color scheme** also allows an
explicit light or dark palette. Both use GitHub-inspired neutral surfaces,
blue selections and readable text. System mode chooses the light or dark
variant, rather than reproducing the desktop's colors or widget style.

Translations from the original application are reused for matching strings in
Estonian, Italian, Portuguese, Romanian and Russian; new or unmatched strings
remain in English. This is not yet a complete feature-parity or security audit
of the legacy application.

## Acknowledgements and third-party code

NetactView builds on the work of these open-source projects. Thank you to
their authors and contributors.

| Project | Used for | How it is used | License |
| --- | --- | --- | --- |
| [Net Activity Viewer](https://netactview.sourceforge.net/) by Mihai Varzaru | The original application | Connections backend, filters and translations reused from `legacy/` | GPL-2.0-or-later |
| [NetHogs](https://github.com/raboof/nethogs) | Process Bandwidth tab | Idea and output design inspiration; versions up to 0.2.9 bundled its library, 0.3.0 replaced it with an eBPF engine and no code remains | GPL-2.0 |
| [dnspeep](https://github.com/jvns/dnspeep) by Julia Evans | DNS History tab (originally "DNS Peep") | Idea and design inspiration; no code copied | MIT |
| [libbpf](https://github.com/libbpf/libbpf) | eBPF monitoring and DNS process attribution | Statically linked into `netactview-activity`, `netactview-bandwidth` and `netactview-dns-history` | LGPL-2.1 OR BSD-2-Clause |
| [Qt 6](https://www.qt.io/) | User interface, Wayland and X11 support | Dynamically linked and bundled in the AppImage | LGPL-3.0 |
| [GLib](https://gitlab.gnome.org/GNOME/glib) and [libgtop](https://gitlab.gnome.org/GNOME/libgtop) | Legacy connection and process backend | Dynamically linked | LGPL-2.1-or-later / GPL-2.0-or-later |
| [sharun](https://github.com/VHSgunzo/sharun) and [uruntime](https://github.com/VHSgunzo/uruntime) | AppImage packaging | Bundled launcher and runtime | MIT |

The AppImage ships the sharun/uruntime licences and the Debian copyright files of every bundled or
statically linked system library in its `licenses/` directory (see
`licenses/README` inside the image).

### Keeping third-party code up to date

`third_party/upstream.json` pins the version and SHA-256 hash of the bundled
sharun and uruntime executables and lists the files that mention the version. The weekly
`.github/workflows/upstream-updates.yml` workflow (also runnable manually):

- checks for newer releases of sharun and uruntime;
- for each update, downloads the new executable, updates version references
  and hashes, builds and runs the tests, then opens a pull request named
  `Update <name> to <version>` for review (a draft if the build or tests fail).
  Update pull requests may only change `third_party/` and `README.md`;
- opens an issue when an idea-only project such as NetHogs or dnspeep changes. After
  reviewing it, update its `reviewed` commit in `upstream.json` by hand.

Nothing is merged automatically. Pull requests opened with the default
workflow token do not trigger CI; add a fine-grained token with contents and
pull-requests write access as the `UPSTREAM_PR_TOKEN` repository secret so the
AppImage workflow runs on them. The same steps can be run locally:

```sh
python3 tools/update-third-party.py check
python3 tools/update-third-party.py apply sharun 0.8.2 --body pr-body.md
```

## Build and test

Install a C/C++ compiler, CMake, make, pkg-config, gettext, Qt 6 Widgets,
Network, Concurrent and Test development packages, GLib and libgtop
development packages, and the Qt 6 Wayland runtime plugin. On Ubuntu 24.04:

```sh
sudo apt install build-essential cmake pkg-config gettext qt6-base-dev qt6-wayland libglib2.0-dev libgtop2-dev libgl1-mesa-dev
```

The DNS History, brief activity and Process Bandwidth helpers also require
`clang`, `python3`, `libbpf-dev`, `libelf-dev`, and `zlib1g-dev` to compile
the embedded eBPF programs and static helpers.

```sh
sudo apt install clang python3 libbpf-dev libelf-dev zlib1g-dev
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
make -C tests check
./build/netactview-qt
```

The default tests use `/proc` and live local sockets and do not require root.
The live eBPF attribution test is opt-in and requires root plus kernel tracing
support: run `NETACTVIEW_TEST_BPF=1 ctest --test-dir build --output-on-failure`.
Live tests of the bandwidth helper (`NETACTVIEW_TEST_BANDWIDTH=1`) and DNS capture
(`NETACTVIEW_TEST_CAPTURE=1`) also require root and should run in a disposable
container. The activity helper's live test similarly requires root, eBPF tracing
and an isolated network namespace: `NETACTVIEW_TEST_ACTIVITY=1 ctest --test-dir
build -R activity-helper --output-on-failure`.

## Brief activity alerts

In Connections, start **Brief activity alerts**. It is off by default and
does not require Process Bandwidth. It monitors the application's network
namespace, including other users' processes, and records addresses, ports and
process names but not packet contents. Stopping or closing the application
detaches the monitor. After attaching its eBPF programs, the helper runs as the
invoking user and retains only CAP_BPF for reading its event-loss counter.

TCP alerts include attempts and established connections whose observed
lifetime is at most five seconds. Outgoing lifetimes start at SYN_SENT;
accepted connections start when established. They end at TIME_WAIT or CLOSE,
which may be later than an application closing its socket. Connections
already established when monitoring starts, failed attempts not reaching
SYN_SENT, and activity missed before a hook is attached cannot be reported.
UDP, ICMP and ICMPv6 records represent successful socket send or receive
operations, not connection lifetimes. They do not include automatic kernel
traffic or packets that no process reads; one operation can produce multiple
packets. Unsupported kernel hooks and dropped events are reported in the
status and mean the list may be incomplete.

Right-click a Connections or activity row and choose **Investigate connection
attempts** to trace the selected process for up to 60 seconds. This captures
syscall timestamps and stacks for `connect()` calls; it requires `/usr/bin/strace`
and a process owned by the logged-in user. Only threads present when tracing
starts are targeted, not new threads or child processes. A stack can identify a caller and
show that a timer callback or event dispatch was active, but cannot reliably
identify the exact timer or reconstruct the user action that scheduled it.
Tracing starts only when requested and cannot recover earlier calls. Output is
temporary and may contain local paths and addresses.

Use the protocol menu and comma-separated exclusion list to filter alerts.
Alerts appear newest first. **Group by process** keeps each process's alerts
together, with the most recently active process first and its newest alert on top.
Right-click an alert to copy the selected rows or the clicked column.
Exclusions match the exact, case-sensitive kernel process name (which may be
truncated to 15 bytes), not its full path; Unknown owners are never excluded.
Escape a comma or backslash in a name with a backslash.
Names and PIDs describe the process observed initiating or accepting TCP, or
performing the UDP/ICMP operation, not necessarily every process that may later
share a socket. The list retains at most 4096 records in memory, including
filtered records, until cleared or the application exits; it is not saved.
The displayed time is when NetactView received the record.
Use **Export** to save visible or selected alerts as CSV or text. Exported files
may contain sensitive network addresses and process names; they are not removed
automatically. The indicator beside the start button shows whether monitoring
is stopped, starting, active, or reporting incomplete data.

## Security overview

In **Connections**, press **Start security monitoring** to start this opt-in
monitor using the shared privileged session. It is off at startup and does not
require brief activity monitoring. Outbound events come from TCP SYN_SENT starts and successful
UDP sends, not inferred snapshot directions. This includes long-lived TCP
connections and refused TCP attempts reaching SYN_SENT, but not attempts failing
before that state. Only public remote addresses produce outbound alerts.
TCP listeners come from periodic Connections snapshots; short-lived listeners
may be missed. These observations do not determine firewall exposure and do
not block traffic or prove malicious activity.

The first five minutes of healthy capture learn observed outbound destinations.
The first complete listener snapshot seeds existing known-owner listeners.
After learning, first-seen process-name/protocol/address/port combinations
produce alerts; new listeners can alert immediately after initial seeding.
Click **Listeners**, **Outbound**, or **All alerts** to filter the newest-first
list. Right-click alerts to **Mark selected as known**. Unknown owners cannot
be marked known or silently learned. Process names can be truncated to 15 bytes
or spoofed; a known name or endpoint is **not** a trusted executable identity.

**Settings** controls local baseline persistence, opt-in desktop notifications
and alert retention (1–168 hours, default 24). Persistence is enabled by default
but does not capture anything until monitoring is authorized. The baseline
stores up to 8192 SHA-256 hashes of observation tuples, including learning
progress, in application settings; hashes are not encryption. Turning persistence
off deletes the saved baseline but keeps the current in-memory baseline.
**Reset baseline and restart learning** forgets known entries and alerts.
Notifications contain only an aggregate count, no process or endpoint details,
and are limited to one per minute after learning. An unavailable notification
service disables notifications with a visible warning.

Alerts are held only in memory (maximum 1024), with up to 4096 deduplication
entries during the retention window. Capacity limits, unsupported hooks,
dropped events, missing listeners, authorization failures and storage errors
are shown in the overview. Event-loss and hook warnings pause learning until
monitoring is restarted; baseline errors require a reset. The stream observes
only the application's network namespace, including other users' processes.
It does not decrypt encrypted DNS or inspect packet contents.

## AppImage

`.github/workflows/appimage.yml` builds an x86_64 AppImage using sharun v0.8.1
and uruntime v0.8.5 (downloaded and hash-checked by
`tools/update-third-party.py fetch-tools` from the pins in
`third_party/upstream.json`), tests the source, and starts
the image as an unprivileged user under both X11 and headless Weston in a clean
Ubuntu 22.04 container. A successful run uploads the image as a workflow
artifact. Failures stop the workflow for investigation; it does not attempt
automatic source modifications.

The version is defined in `CMakeLists.txt`. It is embedded in the application
and AppImage, and used in the default filename
`NetactView-<version>-x86_64.AppImage`. Run the application with `--version`
to display it. The AppImage desktop entry also includes `X-AppImage-Version`
for managers such as Gear Lever.

For a local build, install `pax-utils`, `python3-pyelftools`, `squashfs-tools`
and Qt 6 platform plugins, then supply the verified executables to the packer:

```sh
python3 tools/build-appimage.py --binary build/netactview-qt \
  --helper build/netactview-helper --dns-history build/netactview-dns-history \
  --sharun /path/to/sharun-x86_64 --runtime /path/to/uruntime-appimage-squashfs-lite-x86_64 \
  --work-dir appimage-work
```

The work directory and output file must not already exist; use `--output` to
choose a different filename. Where FUSE
is unavailable, start the image with `--appimage-extract-and-run`. The image
has been smoke-tested on Ubuntu 22.04 and 24.04, not every distribution or
architecture.
The AppImage uses the host's Wayland client libraries so they stay ABI-compatible
with the host's Mesa/EGL drivers.
The AppImage bundles the OpenSSL libraries used by Qt for WHOIS lookups
and uses the host's certificate trust store. Run
`./NetactView-<version>-x86_64.AppImage --appimage-extract-and-run --check-tls`
to check that TLS initializes without making a network request.

## Privileged helpers and optional process details

In the AppImage, open **Edit** to check the helper installation status. The
menu reports whether files are missing or untrusted, match the bundled helpers
and policies, or need updating. If the check cannot run, status is unavailable.
The check does not require administrator authorization.

Choose **Edit > Install or update privileged helpers...** to install or update
the Connections helper, the brief activity helper, the DNS History helper
(including optional eBPF attribution support), the Process Bandwidth helper and
their polkit policies. This starts or reuses one restricted privileged session. The first
privileged feature started can also create the session and install/update these
files when needed, provided the DNS History session launcher is trusted. If it
is missing or untrusted, use this action to stage the bundled installer. Later
privileged features reuse the same authorization. If the session is already
active, this action refreshes the files without another authorization. The
broker accepts only fixed NetActView helper operations and
stops when the application closes. Only proceed if you trust the AppImage.
Files are installed root-owned under
`/usr/local/libexec` and `/usr/share/polkit-1/actions`. A polkit authentication
agent and `/usr/bin/pkexec` are required. The installer is temporarily copied
to `/tmp` so polkit can access it even when the AppImage is mounted using FUSE;
`/tmp` must allow executable files. Upgrading also removes the superseded
standalone DNS capture and attribution helpers and the old attribution policy.

Inspecting other users' Connections process details is a separate, optional
feature. Choose **Edit > Authorize Connections process details...** to start it;
disable it to terminate that helper. It can read other users'
process names and command lines until disabled or the GUI exits. It returns
socket-owner details and performs no writes or arbitrary commands. It is not
setuid. The feature shares the application-session broker authorization.

For native builds, configure the final prefix before building and install the
helpers and their policies as root in one operation:

```sh
cmake -S . -B build -DCMAKE_INSTALL_PREFIX=/usr/local -DNETACTVIEW_INSTALL_HELPER=ON
cmake --build build
sudo cmake --install build
```

The helpers and policies must be root-owned and installed under root-owned,
non-writable directories. The GUI and helpers must be built with the same
installation prefix; changing the prefix only at install time is not supported.
The policy directory defaults to `/usr/share/polkit-1/actions` and can be set
at configure time using `NETACTVIEW_POLKIT_ACTIONS_DIR`.

The helper has not undergone an independent security audit, and interactive
authorization on KDE has not been verified. Cross-user access was tested with
a temporary polkit rule in an isolated container, not with a real user
authentication prompt.

## Optional Process Bandwidth monitoring

The **Process Bandwidth** tab lists programs using the network, with PID, user,
interface, current sent and received rates (measured over the last second),
totals and a **Traffic** bar. The bar compares each row's total traffic with the
busiest row, split into received (solid) and sent (light), and is labelled with
the row's share of all traffic. Choose one interface or **All active interfaces**
(non-loopback interfaces that are up).

The kernel counts every packet of every socket (TCP, UDP and other protocols,
IPv4 and IPv6) with eBPF programs attached to the root cgroup, keyed by socket,
interface, remote address and ports. Byte counts are IP-level, so they include
protocol headers and retransmissions. eBPF hooks on connect, accept, listen,
send, receive and close record which process uses each socket at that moment,
so even programs that exit within a fraction of a second, such as DNS tools,
are named. When monitoring starts, a one-time eBPF iterator records the owners
of all sockets that are already open, so idle connections are attributed too.
Packets that the kernel sends or receives for a connection without its socket,
such as acknowledgements and resets after a program closed it, are attributed
to the program that last used the same addresses and ports (remembered for
three minutes, longer than TCP's TIME_WAIT). No packet is copied to user space
and nothing is captured.

Expand a row to see the remote IP addresses it exchanged data with. Connections
to the same address on different ports are combined. **Group by program**
combines processes with the same program name and user into one row; processes
of different users stay separate. ICMP echo traffic is attributed to the process
using raw or ping sockets, including `ping`. Traffic of sockets that belong to
no program, such as kernel WireGuard tunnels or resets for connections no
program has used, is shown as **Kernel (no process)**. Loopback
traffic is counted at both ends: as sent by the sending process and received by
the receiving one. Traffic of processes in containers with their own network
namespace is shown on the interface `container`. If the kernel's flow table
fills up, the tab shows a warning that some traffic was not counted.
Idle processes and totals are kept, including across restarts, until you press
**Clear**. Right-click to copy rows or a column, and use **Export** to save CSV
or text (remote addresses are exported as extra rows).

Starting requires an active NetActView privileged session, Linux 5.15 or later with kernel BTF
(`/sys/kernel/btf/vmlinux`) and the unified cgroup v2 hierarchy (the default
on current distributions). The `netactview-bandwidth` helper statically links
libbpf. After loading its eBPF programs, it switches to your user account and
keeps only `CAP_BPF`, which is needed to read the kernel counters. It also
clears its environment and sets no-new-privileges, non-dumpable and a reduced
capability bounding set. Packet contents are never read. The helper stops, and
the kernel removes its programs, when you press **Stop monitoring** or close
NetactView.

Process names come from each program's command line (`argv[0]`), so programs
can choose misleading names. Hover over a process to see the full name, and use
the Program column. The GUI validates every helper record and limits record
size and the number of rows.

## Optional DNS History capture

Starting capture in the **DNS History** tab is always opt-in and requires an
active NetActView privileged session. If enabled, eBPF process
attribution uses that session too. Only the selected interface is
captured; the helper permanently drops root, groups and capabilities before
processing packets. Select the loopback interface to observe queries to a
local DNS stub.

Process and PID are **Unknown** unless you enable **Use eBPF process
attribution** before starting capture. While active, eBPF observes outgoing UDP
port 53 packets and TCP port 53 socket ownership across interfaces in the local
network namespace; DNS History only displays packets from the selected
interface. UDP events are matched by endpoints, DNS question and timing; TCP
events are matched conservatively by connection and timing. A startup socket
snapshot records owners of existing TCP connections when supported; snapshot
and send events are considered only within 100 ms of the observed query.
Attribution requires
kernel BTF (`/sys/kernel/btf/vmlinux`) and BPF tracing attachment support; the
old syscall tracefs paths are not used. Ambiguous or unmatched queries show **Unknown**.
For a TCP connection established before capture, reassembly can start only when
a complete DNS message begins at a captured packet boundary; partial or
out-of-order initial messages may be missed.
The Process column shows the Linux process name, not the worker thread name.
An application subprocess or a shared resolver such as systemd-resolved can
appear instead of the parent application. In PID namespaces, a reported PID
may use the host PID namespace. Encrypted DNS is not visible.

## Legacy source

`legacy/` contains the recovered upstream Bazaar source, licensed
GPL-2.0-or-later; see `legacy/COPYING`. The old GTK application depends on
obsolete GNOME libraries and its root-restart feature has not been reviewed
for modern security. Do not use it as a privileged application.

Upstream: https://netactview.sourceforge.net/
