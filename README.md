# NetactView

NetactView displays Linux TCP and UDP connections and associated process
details. The Qt 6 application supports native Wayland and X11 without the
legacy GNOME 2 or GTK dependencies.

The interface includes IPv4 and IPv6 monitoring, filtering and sorting,
configurable columns, connection highlighting and closed-connection tracking,
network byte totals and rates, clipboard copying, text and CSV export, and
persistent settings. Reverse DNS is opt-in. CSV fields that could be
interpreted as spreadsheet formulas are prefixed with an apostrophe. Connection
and process visibility depends on Linux permissions and namespaces. The GUI
refuses to run as root.

Enable **Edit > Resolve host names** to perform reverse DNS lookups and show
the Remote Host column. Lookups contact the configured resolver; the optional
Local Host column can be enabled under **View > Columns**.

DNS History is opt-in and captures plaintext UDP/TCP port 53 traffic only on a
user-selected interface. The GUI never requests root privileges directly:
installing the separate helper and starting capture each use their own polkit
authorization. Capture is kept in memory (4096 rows), and encrypted DNS cannot
be decrypted. Use Clear or Export explicitly; DNS history is not saved
automatically.
In DNS History, right-click a row to copy the selected rows or the clicked
column's values for those rows.

The color scheme follows the desktop appearance portal when available, with
a KDE color-configuration fallback. **View > Color scheme** also allows an
explicit light or dark palette. The bundled palette is not the native Breeze
widget style and does not reproduce every desktop color.

Translations from the original application are reused for matching strings in
Estonian, Italian, Portuguese, Romanian and Russian; new or unmatched strings
remain in English. This is not yet a complete feature-parity or security audit
of the legacy application.

## Build and test

Install a C/C++ compiler, CMake, make, pkg-config, gettext, Qt 6 Widgets,
Network, Concurrent and Test development packages, GLib and libgtop
development packages, and the Qt 6 Wayland runtime plugin. On Ubuntu 24.04:

```sh
sudo apt install build-essential cmake pkg-config gettext qt6-base-dev qt6-wayland libglib2.0-dev libgtop2-dev libgl1-mesa-dev
```

The optional DNS attribution helper also requires `clang`, `python3`,
`libbpf-dev`, `libelf-dev`, and `zlib1g-dev` to compile its embedded eBPF
program and static helper:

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

## AppImage

`.github/workflows/appimage.yml` builds an x86_64 AppImage using sharun v0.8.1
and uruntime v0.8.5, verifies their SHA-256 hashes, tests the source, and starts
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
  --helper build/netactview-helper --dns-capture build/netactview-dns-capture \
  --dns-attribution build/netactview-dns-attribution \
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

## Optional privileged process details

The AppImage includes a self-contained helper installer. Choose **Edit >
Install privileged helper...**, review the destination paths, and approve the
administrator authentication prompt. Only install it if you trust the
AppImage. It copies the helper to `/usr/local/libexec/netactview-helper` and
its policy to `/usr/share/polkit-1/actions/`, owned by root. A polkit
authentication agent and `/usr/bin/pkexec` are required. Installing or updating
the helper is separate from authorizing process inspection. The installer is
temporarily copied to `/tmp` so that polkit can access it even when the
AppImage is mounted using FUSE; `/tmp` must allow executable files.

## Optional DNS History capture

The AppImage includes a separate DNS capture helper. Choose **Edit > Install
DNS capture helper...** to install it in `/usr/local/libexec` and add a
separate polkit action. Opening the **DNS History** tab and starting capture is
always opt-in, and each capture run requests administrator authorization.
Only the selected interface is captured; the helper permanently drops root,
groups and capabilities before processing packets. Select the loopback
interface to observe queries to a local DNS stub.

Process and PID are **Unknown** unless you separately install the optional
eBPF helper using **Edit > Install DNS attribution helper...**, then enable
**Use eBPF process attribution** before starting capture. If upgrading from
v0.2.1 or earlier, reinstall the DNS capture helper from the new AppImage so it
provides the source port needed for matching. Enabling attribution requests
a second administrator authorization. While active, eBPF observes outgoing UDP
port 53 packets across interfaces in the local network namespace; DNS History
only displays packets from the selected interface. Transient events are matched
in memory by both endpoints, DNS question and timing. Attribution requires
kernel BTF (`/sys/kernel/btf/vmlinux`) and BPF tracing attachment support; the
old syscall tracefs paths are not used. TCP and unmatched queries show **Unknown**.
The Process column shows the Linux process name, not the worker thread name.
An application subprocess or a shared resolver such as systemd-resolved can
appear instead of the parent application. In PID namespaces, a reported PID
may use the host PID namespace. Encrypted DNS is not visible.

For native builds, the helper can instead be installed with CMake. Configure
the final prefix before building and install as root:

```sh
cmake -S . -B build -DCMAKE_INSTALL_PREFIX=/usr/local -DNETACTVIEW_INSTALL_HELPER=ON
cmake --build build
sudo cmake --install build
```

The helper and policy must be root-owned and installed under root-owned,
non-writable directories. Choose **Edit > Authorize process details...** to
request authorization; disable it to terminate the helper. Once authorized,
the helper can read other users' process names and command lines until disabled
or the GUI exits. It returns socket-owner details and performs no writes or
arbitrary commands. It is not setuid. The GUI and helper must be built with the same installation prefix; changing the
prefix only at install time is not supported. The policy directory defaults to
`/usr/share/polkit-1/actions` and can be set at configure time using
`NETACTVIEW_POLKIT_ACTIONS_DIR`.

The helper has not undergone an independent security audit, and interactive
authorization on KDE has not been verified. Cross-user access was tested with
a temporary polkit rule in an isolated container, not with a real user
authentication prompt.

## Legacy source

`legacy/` contains the recovered upstream Bazaar source, licensed
GPL-2.0-or-later; see `legacy/COPYING`. The old GTK application depends on
obsolete GNOME libraries and its root-restart feature has not been reviewed
for modern security. Do not use it as a privileged application.

Upstream: https://netactview.sourceforge.net/
