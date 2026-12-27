// SPDX-License-Identifier: GPL-2.0-or-later
#include "helpdialog.h"

#include <QCoreApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QListWidget>
#include <QSplitter>
#include <QTextBrowser>
#include <QVBoxLayout>
#include <QVector>

namespace {
class HelpDialog : public QDialog
{
    Q_DECLARE_TR_FUNCTIONS(HelpDialog)

public:
    HelpDialog(QWidget *parent, HelpTopic initialTopic);
};

struct Topic {
    HelpTopic id;
    QString title;
    QString content;
};

HelpDialog::HelpDialog(QWidget *parent, HelpTopic initialTopic) : QDialog(parent)
{
    setObjectName(QStringLiteral("helpDialog"));
    setWindowTitle(tr("NetactView Help"));
    resize(900, 600);

    const QVector<Topic> topics{
        {HelpTopic::Overview, tr("Getting started"),
         tr("<h2>Getting started</h2>"
            "<p>NetactView has three sections:</p>"
            "<ul><li><b>Connections</b> shows TCP and UDP socket snapshots and optional brief activity alerts.</li>"
            "<li><b>DNS History</b> records selected plaintext DNS traffic when capture is enabled.</li>"
            "<li><b>Process Bandwidth</b> shows per-process network traffic when monitoring is enabled.</li></ul>"
            "<p>Choose a topic on the left for instructions and limitations. The optional monitors are "
            "off by default and require one shared administrator-authorized session. The graphical application must not run as root.</p>"
            "<p>Right-click a public address in Connections, Process Bandwidth or DNS History for a WHOIS lookup. "
            "The lookup sends that address to the appropriate registry using HTTPS; it does not identify the "
            "service using the address or establish whether traffic is safe.</p>")},
        {HelpTopic::Connections, tr("Connections"),
         tr("<h2>Connections</h2>"
            "<p>Connections periodically reads IPv4 and IPv6 TCP and UDP sockets and their process details. "
            "The default refresh interval is one second; use the toolbar to change it, refresh manually or "
            "disable automatic refresh. A socket that opens and closes between snapshots may never appear. "
            "ICMP is not part of this snapshot.</p>"
            "<p>Socket is the kernel socket inode. It can help distinguish connections, but may be "
            "reused after a socket closes and does not indicate network traffic.</p>"
            "<p><b>Sent to IP</b> and <b>Received from IP</b> show observed per-second rates for "
            "the process and remote address across all its sockets and ports, not for an individual "
            "socket. Matching rows repeat the same rates. A red dot means sent activity, a green dot "
            "received activity, and a gray dot a reported zero; a dash means a rate is unavailable. "
            "Rates scale automatically using 1024-byte steps. Start Process Bandwidth to "
            "collect rates on its selected interface. Attribution and capture can be incomplete, "
            "so a zero does not prove that no traffic occurred.</p>"
            "<p><b>View</b> controls columns, colors, port names and whether closed or not-established "
            "connections are shown. Previously observed closed rows are retained briefly. Visibility of "
            "process names and commands depends on permissions and namespaces.</p>"
            "<p>Right-click a row and choose <b>Process details</b> for live process information. "
            "PIDs can be reused, so live details are not verified as the snapshot socket owner.</p>"
            "<h3>Security overview</h3>"
            "<p><b>Start security monitoring</b> starts outbound TCP attempt and successful "
            "UDP-send capture. It is off at startup. The first five minutes of healthy capture learn public "
            "destinations; the first complete snapshot seeds existing TCP listeners. New listeners and "
            "first-seen public destinations appear in the overview. Click the counts to filter alerts and "
            "right-click to mark known-owner observations known.</p>"
            "<p><b>Settings</b> controls baseline persistence, opt-in aggregate desktop notifications "
            "(at most one per minute) and in-memory alert retention. Reset forgets the baseline and restarts "
            "learning. Unknown owners cannot be learned or marked known. Process names can be spoofed; "
            "known does not mean safe. No traffic is blocked or firewall exposure verified. Short-lived "
            "listeners, other network namespaces and incomplete hooks can limit visibility. Warnings "
            "pause learning until restart or baseline reset.</p>"
            "<p><b>Edit &gt; Authorize Connections process details...</b> starts a helper "
            "to inspect other users' socket owners using the shared session. Disable it or close the application to stop the helper. "
            "Use brief activity alerts to observe activity between snapshots.</p>")},
        {HelpTopic::Activity, tr("Brief activity alerts"),
         tr("<h2>Brief activity alerts</h2>"
            "<p>In Connections, install the privileged helpers, then press <b>Start monitoring</b> in "
            "Brief activity alerts. It uses the shared privileged session and does not require Process Bandwidth. "
            "The monitor observes the application's network namespace, including other users' processes. "
            "Right-click a connection or activity row and choose <b>Investigate connection attempts</b> "
            "to trace connect() calls for up to 60 seconds. Only the selected process's existing "
            "threads are traced, not new threads or child processes. This requires "
            "<code>/usr/bin/strace</code>, administrator authorization and a process owned by your user.</p>"
            "<p>The investigation view includes syscall timestamps and call stacks. It can show that a "
            "Qt timer callback or event dispatch was active, but cannot reliably identify the exact timer "
            "or reconstruct the original user action. Tracing starts only when you request it and cannot "
            "recover earlier calls. Trace output is temporary and may contain local paths and addresses.</p>"
            "<h3>What appears</h3>"
            "<p>TCP attempts and established connections appear when their observed lifetime is at most "
            "five seconds. Outgoing measurements begin at SYN_SENT; accepted connections begin when "
            "established. They end at TIME_WAIT or CLOSE, potentially after the application closes the "
            "socket. Already-established connections and attempts that never reach SYN_SENT can be missed.</p>"
            "<p>UDP, ICMP and ICMPv6 entries are successful socket send or receive operations, not "
            "connections with a lifetime. Automatic kernel traffic and packets no process reads are not "
            "shown. One operation can produce multiple packets.</p>"
            "<h3>Filter and interpret</h3>"
            "<p>The <b>Protocols</b> menu allows any combination of protocols. Enter comma-separated "
            "process names to exclude; match the exact, case-sensitive kernel name, which may be "
            "truncated to 15 bytes. Escape commas or backslashes with a backslash. Unknown owners are "
            "never excluded. Alerts appear newest first. <b>Group by process</b> keeps each process's "
            "alerts together, ordered by most recent activity. Right-click a row to copy selected rows "
            "or a column. Names and PIDs identify an observed initiator, acceptor or socket user, not "
            "necessarily every process sharing a socket.</p>"
            "<p>The list retains at most 4096 records in memory, including filtered records, and the time "
            "shown is when NetactView received each record. Use Export to save visible or selected alerts; "
            "exports can contain sensitive network and process information. Warnings about missing hooks, "
            "lost events or discarded old records mean the list may be incomplete. No packet contents are read.</p>")},
        {HelpTopic::Dns, tr("DNS History"),
         tr("<h2>DNS History</h2>"
            "<p>The interface list refreshes while capture is stopped, including newly connected interfaces.</p>"
            "<p>Install the privileged helpers, then select an interface and press <b>Start capture</b>. Capture is opt-in and uses "
            "the shared privileged session. DNS History records plaintext UDP and TCP DNS on port 53 on that interface. "
            "Select loopback for a local DNS stub. Encrypted DNS cannot be decoded.</p>"
            "<h3>Process attribution</h3>"
            "<p>To request optional eBPF attribution, enable it before starting capture; it shares the "
            "session. Attribution observes outgoing UDP port 53 packets and TCP port 53 "
            "socket ownership across interfaces in the local network namespace, but matches only rows "
            "from the selected interface. UDP is matched by query; TCP is matched by connection and timing. "
            "Only a unique match is labelled; otherwise Process and PID are <b>Unknown</b>. A startup "
            "socket snapshot can cover existing TCP sockets when supported.</p>"
            "<p>Attribution requires kernel BTF and tracing support. Midstream TCP capture requires a "
            "complete DNS message at a packet boundary. A shared resolver such as systemd-resolved "
            "may appear instead of the original application, and a PID may be from the host PID "
            "namespace. Short-lived sockets and incomplete capture can limit visibility.</p>"
            "<p>Use <b>Clear</b> or <b>Export</b> explicitly. Up to 4096 rows are held in memory; "
            "history is not saved automatically. Right-click a row to copy selected rows or a column.</p>")},
        {HelpTopic::Bandwidth, tr("Process Bandwidth"),
         tr("<h2>Process Bandwidth</h2>"
            "<p>The interface list refreshes while monitoring is stopped, including newly connected interfaces.</p>"
            "<p>Install the privileged helpers, select an interface or all active non-loopback interfaces, then press "
            "<b>Start monitoring</b>. This requires an active shared privileged session, Linux 5.15 or "
            "later, kernel BTF and cgroup v2. After loading its eBPF programs, the helper runs as "
            "your user with only the capability needed to read the counters. Packet contents are never "
            "read. Stop monitoring or close NetactView to detach the programs.</p>"
            "<h3>Reading the table</h3>"
            "<p>The kernel counts IP-level socket traffic, including headers and retransmissions. "
            "Sent and Received are rates over the last second; totals and idle processes remain across "
            "monitor restarts until <b>Clear</b>. The Traffic bar compares each row with the busiest "
            "row and shows its share of total traffic.</p>"
            "<p>Expand a row for remote addresses; connections to the same address on different ports "
            "are combined. <b>Group by program</b> combines processes with the "
            "same program name and user. Loopback traffic is counted at both ends; a separate network "
            "namespace may appear as <b>container</b>.</p>"
            "<h3>Attribution</h3>"
            "<p>Socket-use hooks and, when supported, a startup snapshot help identify processes, "
            "including ping. Packets sent after a socket closes may be attributed to the last observed "
            "owner of the same endpoints. Traffic without an identified process is shown as "
            "<b>Kernel (no process)</b>. Process names come from command lines and can be misleading. "
            "A warning indicates when traffic could not be counted.</p>"
            "<p>Use <b>Export</b> to save the displayed data; it is not saved automatically.</p>")},
        {HelpTopic::Filters, tr("Filters and saving"),
         tr("<h2>Filters and saving</h2>"
            "<h3>Connections</h3>"
            "<p>The Connections filter searches visible columns. With <b>Edit &gt; Filter operators</b> "
            "enabled, combine terms with spaces, <b>OR</b>, <b>!</b> and parentheses; for example "
            "<code>(tcp OR udp) !blocked</code>. Use <b>Case sensitive filter</b> to change matching. "
            "A warning appears if characters were ignored. Right-click a connection for filter and copy actions.</p>"
            "<h3>Other lists</h3>"
            "<p>DNS History and Process Bandwidth have their own text searches. Brief activity has "
            "independent protocol and process-exclusion filters; filtered records remain in memory.</p>"
            "<h3>Save and export</h3>"
            "<p>Use File &gt; Save or Save As for Connections, and the Export buttons for DNS History, "
            "brief activity alerts and Process Bandwidth. CSV fields that could be interpreted as spreadsheet "
            "formulas are prefixed with an apostrophe. Activity alerts are not saved automatically.</p>")},
        {HelpTopic::Privacy, tr("Privileges and privacy"),
         tr("<h2>Privileges and privacy</h2>"
            "<p><b>Edit &gt; Install or update privileged helpers...</b> installs the Connections, "
            "brief activity, DNS History and Process Bandwidth helpers and their policies from the "
            "AppImage. The Edit menu shows whether they match the bundled files, need updating, "
            "are missing or untrusted, or cannot be checked. A polkit agent and "
            "<code>/usr/bin/pkexec</code> are required. Only install "
            "helpers from an AppImage you trust. Native builds can install the helpers separately; "
            "see the project README.</p>"
            "<p>The first privileged feature with a trusted DNS History session launcher starts one session-wide "
            "helper broker; later features reuse it. If that launcher is missing or untrusted, use the installer action to stage the "
            "bundled launcher. Installing or updating helpers starts the session after one administrator authorization; "
            "using the install action again refreshes them through the active session. "
            "The broker accepts only fixed NetActView helper operations and stops when the application closes. "
            "These features may inspect other users' activity.</p>"
            "<p>Brief activity reads addresses, ports and process names but not packet contents. "
            "Process Bandwidth counts traffic without reading packet contents. DNS History captures "
            "plaintext DNS on the chosen interface. Reverse DNS is opt-in and uses the configured "
            "resolver. WHOIS lookups contact a registry only when requested.</p>"
            "<p>Activity and DNS history are kept in memory; DNS data is saved only if exported. "
            "Process Bandwidth data is saved only if exported. The helpers stop when their features "
            "are stopped or the application closes.</p>")},
        {HelpTopic::About, tr("About"),
         tr("<h2>About NetactView</h2>"
            "<p><b>Net Activity Viewer</b> &mdash; version %1</p>"
            "<p>A Linux network activity viewer with a Qt 6 interface for Wayland and X11.</p>"
            "<p>Based on Net Activity Viewer by Mihai Varzaru. DNS History is inspired by dnspeep; "
            "Process Bandwidth is inspired by NetHogs. The project also uses Qt, GLib, libgtop and libbpf.</p>"
            "<p>NetactView is distributed under the GNU General Public License, version 2 or later. "
            "Third-party components have their own licences; see the project README and bundled licences.</p>"
            "<p>Project: <a href=\"https://github.com/mysigninname/NetActView-Appimage\">"
            "github.com/mysigninname/NetActView-Appimage</a></p>")
             .arg(QCoreApplication::applicationVersion().toHtmlEscaped())},
    };

    auto *layout = new QVBoxLayout(this);
    auto *splitter = new QSplitter(this);
    auto *navigation = new QListWidget(splitter);
    navigation->setObjectName(QStringLiteral("helpNavigation"));
    navigation->setAccessibleName(tr("Help topics"));
    auto *content = new QTextBrowser(splitter);
    content->setObjectName(QStringLiteral("helpContent"));
    content->setAccessibleName(tr("Help content"));
    content->setOpenExternalLinks(true);
    splitter->addWidget(navigation);
    splitter->addWidget(content);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes({200, 700});
    layout->addWidget(splitter);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);

    int initialRow = 0;
    for (int i = 0; i < topics.size(); ++i) {
        navigation->addItem(topics[i].title);
        if (topics[i].id == initialTopic) initialRow = i;
    }
    connect(navigation, &QListWidget::currentRowChanged, content, [content, topics](int row) {
        if (row >= 0 && row < topics.size())
            content->setHtml(topics[row].content);
    });
    navigation->setCurrentRow(initialRow);
}
}

void showHelp(QWidget *parent, HelpTopic initialTopic)
{
    HelpDialog dialog(parent, initialTopic);
    dialog.exec();
}
