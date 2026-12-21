// SPDX-License-Identifier: GPL-2.0-or-later
#include "mainwindow.h"
#include "csv.h"
#include "installer.h"
#include "theme.h"

#include <QAction>
#include <QActionGroup>
#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QRegularExpression>
#include <QColor>
#include <QCloseEvent>
#include <QCheckBox>
#include <QComboBox>
#include <QDebug>
#include <QDir>
#include <QFileDialog>
#include <QFile>
#include <QFileInfo>
#include <QHeaderView>
#include <QPushButton>
#include <QTabWidget>
#include <QNetworkInterface>
#include <QHostAddress>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QSaveFile>
#include <QSettings>
#include <QSet>
#include <QSignalBlocker>
#include <QSortFilterProxyModel>
#include <QStandardItemModel>
#include <QStatusBar>
#include <QTableView>
#include <QTemporaryDir>
#include <QTextStream>
#include <QTimer>
#include <QToolBar>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QtConcurrentRun>
#include <algorithm>
#include <cstring>
#include <limits>
#include <memory>
#include <utility>
#include <sys/stat.h>

extern "C" {
#include "filter.h"
}

namespace {
QStringList translatedHeaders()
{
    return {
    QObject::tr("Protocol"), QObject::tr("Local Address"), QObject::tr("Local Port"),
    QObject::tr("State"), QObject::tr("Remote Address"), QObject::tr("Remote Port"),
    QObject::tr("PID"), QObject::tr("Program"), QObject::tr("Command"),
    QObject::tr("Local Host"), QObject::tr("Remote Host")
};
}

class ConnectionFilter : public QSortFilterProxyModel
{
public:
    using QSortFilterProxyModel::QSortFilterProxyModel;
    ~ConnectionFilter() override { FreeFilter(expression); }

    bool setExpression(const QString &text, bool sensitive, bool operators)
    {
        FreeFilter(expression);
        caseSensitive = sensitive;
        const QByteArray folded = (sensitive ? text : text.toCaseFolded()).toUtf8();
        char *mask = nullptr;
        expression = operators ? ParseFilter(folded.constData(), &mask) : ParseFilterNoOperators(folded.constData());
        const bool valid = !mask || !std::strchr(mask, ocIgnored);
        g_free(mask);
        invalidateFilter();
        return valid;
    }

    void setShowUnestablished(bool show) { showUnestablished = show; invalidateFilter(); }
    void columnsChanged() { invalidateFilter(); }
    QTableView *view = nullptr;

protected:
    bool filterAcceptsRow(int row, const QModelIndex &parent) const override
    {
        if (!showUnestablished && sourceModel()->index(row, 3, parent).data().toString() != QLatin1String("ESTABLISHED"))
            return false;
        if (!expression)
            return true;
        QStringList values;
        for (int col = 0; col < sourceModel()->columnCount(); ++col)
            if (!view || !view->isColumnHidden(col))
                values.append(sourceModel()->index(row, col, parent).data().toString());
        const QString joined = values.join(QLatin1Char(' '));
        const QByteArray text = (caseSensitive ? joined : joined.toCaseFolded()).toUtf8();
        return IsFiltered(text.constData(), expression, casSensitive);
    }

private:
    Filter *expression = nullptr;
    bool caseSensitive = false;
    bool showUnestablished = true;
};

ConnectionSnapshot collectConnections()
{
    ConnectionSnapshot result;
    NetConnection *connections = nullptr;
    const unsigned int count = get_net_connections_report(&connections, &result.report);
    result.rows.reserve(static_cast<int>(count));
    auto text = [](const char *s) { return s ? QString::fromUtf8(s) : QString(); };
    for (unsigned int i = 0; i < count; ++i) {
        NetConnection *c = &connections[i];
        result.inodes.append(QString::number(c->inode));
        result.rows.append({
            text(net_connection_get_protocol_name(c)), text(c->localaddress),
            c->localport ? QString::number(c->localport) : QStringLiteral("*"),
            text(net_connection_get_state_name(c)), text(c->remoteaddress),
            c->remoteport ? QString::number(c->remoteport) : QStringLiteral("*"),
            c->pid ? QString::number(c->pid) : QString(), text(c->programname),
            text(c->programcommand), {}, {}
        });
    }
    free_net_connections(connections, count);

    QFile stats(QStringLiteral("/proc/net/dev"));
    if (!stats.open(QIODevice::ReadOnly)) {
        result.statisticsWarning = QObject::tr("Cannot read network statistics: %1").arg(stats.errorString());
    } else {
        const QByteArray contents = stats.read(8 * 1024 * 1024 + 1);
        if (stats.error() != QFileDevice::NoError || contents.size() > 8 * 1024 * 1024) {
            result.statisticsWarning = QObject::tr("Cannot read complete network statistics: %1")
                                           .arg(stats.error() == QFileDevice::NoError
                                                    ? QObject::tr("file is too large") : stats.errorString());
        } else {
            quint64 received = 0, sent = 0;
            bool valid = true;
            const QList<QByteArray> lines = contents.split('\n');
            if (lines.size() < 3)
                valid = false;
            for (int i = 2; i < lines.size(); ++i) {
                if (lines[i].trimmed().isEmpty())
                    continue;
                const int colon = lines[i].lastIndexOf(':');
                if (colon < 0) { valid = false; break; }
                if (lines[i].left(colon).trimmed() == "lo")
                    continue;
                const QList<QByteArray> fields = lines[i].mid(colon + 1).simplified().split(' ');
                if (fields.size() < 16) { valid = false; break; }
                bool rxOk, txOk;
                const quint64 rx = fields[0].toULongLong(&rxOk);
                const quint64 tx = fields[8].toULongLong(&txOk);
                if (!rxOk || !txOk || rx > std::numeric_limits<quint64>::max() - received ||
                    tx > std::numeric_limits<quint64>::max() - sent) { valid = false; break; }
                received += rx;
                sent += tx;
            }
            if (valid) {
                result.bytesReceived = received;
                result.bytesSent = sent;
                result.statisticsValid = true;
            } else
                result.statisticsWarning = QObject::tr("Network statistics are malformed or overflowed.");
        }
    }
    return result;
}

bool trustedFile(const QString &path, bool executable)
{
    const QByteArray absolute = QFile::encodeName(path);
    if (!absolute.startsWith('/'))
        return false;
    struct stat root{};
    if (lstat("/", &root) != 0 || !S_ISDIR(root.st_mode) || root.st_uid != 0 ||
        (root.st_mode & (S_IWGRP | S_IWOTH)) != 0)
        return false;
    const QList<QByteArray> components = absolute.split('/');
    QByteArray current;
    for (int i = 1; i < components.size(); ++i) {
        if (components[i].isEmpty() || components[i] == "." || components[i] == "..")
            return false;
        current += '/' + components[i];
        struct stat st{};
        if (lstat(current.constData(), &st) != 0 || st.st_uid != 0 ||
            (st.st_mode & (S_IWGRP | S_IWOTH)) != 0)
            return false;
        if (i + 1 == components.size()) {
            if (!S_ISREG(st.st_mode) || (executable && !(st.st_mode & S_IXUSR)))
                return false;
        } else if (!S_ISDIR(st.st_mode)) {
            return false;
        }
    }
    return true;
}

QString dnsAttributionKey(const QJsonObject &object)
{
    const QString transport = object.value(QStringLiteral("transport")).toString().toUpper();
    const QString client = object.value(QStringLiteral("client")).toString();
    const QString server = object.value(QStringLiteral("server")).toString();
    const QString name = object.value(QStringLiteral("name")).toString().toCaseFolded();
    const int port = object.value(QStringLiteral("serverPort")).toInt(-1);
    const int clientPort = object.value(QStringLiteral("clientPort")).toInt(-1);
    const int recordClass = object.value(QStringLiteral("class")).toInt(-1);
    const int id = object.value(QStringLiteral("id")).toInt(-1);
    const int type = object.value(QStringLiteral("type")).toInt(-1);
    if (transport != QLatin1String("UDP") || client.isEmpty() || server.isEmpty() ||
        name.isEmpty() || port != 53 || clientPort <= 0 || clientPort > 65535 ||
        recordClass < 0 || recordClass > 65535 || id < 0 || id > 65535 || type < 0 || type > 65535)
        return {};
    return QStringList{transport, client, QString::number(clientPort), server, QString::number(port),
                       QString::number(id), QString::number(type), QString::number(recordClass), name}
        .join(QLatin1Char('|'));
}
}

QString NetworkStatistics::update(quint64 received, quint64 sent, qint64 now)
{
    if (!initialized || received < previousReceived || sent < previousSent) {
        initialized = true;
        baseReceived = previousReceived = received;
        baseSent = previousSent = sent;
        previousTime = now;
        receiveRate = sendRate = 0;
    } else if (now - previousTime >= 1000) {
        const double seconds = (now - previousTime) / 1000.0;
        receiveRate = (received - previousReceived) / seconds;
        sendRate = (sent - previousSent) / seconds;
        previousReceived = received;
        previousSent = sent;
        previousTime = now;
    }
    return QObject::tr("Received: %1 bytes (+%2 bytes/s); sent: %3 bytes (+%4 bytes/s).")
        .arg(received - baseReceived).arg(receiveRate, 0, 'f', 0)
        .arg(sent - baseSent).arg(sendRate, 0, 'f', 0);
}

MainWindow::MainWindow()
    : model(new QStandardItemModel(this)), proxy(new ConnectionFilter(this)),
      table(new QTableView(this)), filter(new QLineEdit(this)),
      status(new QLabel(this)), timer(new QTimer(this)), helperTimeout(new QTimer(this)),
      helper(new QProcess(this)), dnsCapture(new QProcess(this)),
      dnsAttributionProcess(new QProcess(this)), tabs(new QTabWidget(this)),
      dnsModel(new QStandardItemModel(this)), dnsProxy(new QSortFilterProxyModel(this)),
      dnsTable(new QTableView(this)), dnsFilter(new QLineEdit(this)),
      dnsInterface(new QComboBox(this)), dnsStart(new QPushButton(tr("Start capture"), this)),
      dnsAttribution(new QCheckBox(tr("Use eBPF process attribution"), this)),
      dnsStatus(new QLabel(tr("Capture stopped. No DNS packets are recorded."), this)),
      theme(new ThemeManager(this)),
      helperAction(nullptr), dnsAction(nullptr), autoRefreshAction(nullptr),
      closedAction(nullptr), unestablishedAction(nullptr), colorsAction(nullptr),
      caseAction(nullptr), operatorsAction(nullptr), portNamesAction(nullptr), interval(nullptr), filterWarning(nullptr)
{
    setWindowTitle(tr("Net Activity Viewer"));
    resize(1000, 600);
    headers = translatedHeaders();
    nactv_net_init();
    historyClock.start();
    model->setHorizontalHeaderLabels(headers);
    proxy->setSourceModel(model);
    proxy->setSortRole(Qt::UserRole);
    table->setModel(proxy);
    table->setObjectName(QStringLiteral("connections"));
    table->setSortingEnabled(true);
    static_cast<ConnectionFilter *>(proxy)->view = table;
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->horizontalHeader()->setStretchLastSection(true);
    table->horizontalHeader()->setSectionsMovable(true);
    table->setColumnHidden(9, true);
    filter->setPlaceholderText(tr("Filter (terms, OR, ! and parentheses)"));
    filter->setObjectName(QStringLiteral("filter"));
    filter->setMaxLength(1024);
    auto updateFilterColors = [this](const QPalette &palette) {
        filter->setStyleSheet(palette.color(QPalette::Base).lightness() < 128
                                  ? QStringLiteral("QLineEdit#filter { color: white; background-color: #1e1e20; }")
                                  : QString());
    };
    connect(qApp, &QApplication::paletteChanged, this, updateFilterColors);
    updateFilterColors(qApp->palette());
    filterWarning = new QLabel(tr("Some filter characters were ignored; check the expression."), this);
    filterWarning->setVisible(false);
    connect(filter, &QLineEdit::textChanged, this, [this] { updateFilter(); });

    auto *connections = new QWidget(this);
    auto *layout = new QVBoxLayout(connections);
    layout->addWidget(filter);
    layout->addWidget(filterWarning);
    layout->addWidget(table);
    tabs->addTab(connections, tr("Connections"));

    dnsModel->setHorizontalHeaderLabels({
        tr("Time"), tr("Transport"), tr("Client"), tr("Server"),
        tr("Name"), tr("Type"), tr("Result"), tr("Process"), tr("PID")
    });
    dnsProxy->setSourceModel(dnsModel);
    dnsProxy->setFilterCaseSensitivity(Qt::CaseInsensitive);
    dnsProxy->setFilterKeyColumn(-1);
    dnsTable->setModel(dnsProxy);
    dnsTable->setObjectName(QStringLiteral("dnsPeepTable"));
    dnsTable->setSortingEnabled(true);
    dnsTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    dnsTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    dnsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    dnsTable->horizontalHeader()->setStretchLastSection(true);
    for (auto *view : {table, dnsTable}) {
        view->setContextMenuPolicy(Qt::CustomContextMenu);
        connect(view, &QTableView::customContextMenuRequested, this,
                [this, view](const QPoint &position) { contextMenu(view, position); });
    }
    dnsFilter->setObjectName(QStringLiteral("dnsPeepFilter"));
    dnsFilter->setPlaceholderText(tr("Search DNS names, addresses or answers"));
    dnsFilter->setMaxLength(1024);
    dnsInterface->setObjectName(QStringLiteral("dnsPeepInterface"));
    for (const auto &interface : QNetworkInterface::allInterfaces()) {
        if (!(interface.flags() & QNetworkInterface::IsUp))
            continue;
        dnsInterface->addItem(interface.humanReadableName().isEmpty()
                                  ? interface.name() : interface.humanReadableName() + " (" + interface.name() + ")",
                              interface.name());
    }
    dnsInterface->insertItem(0, tr("Select interface"), QString());
    dnsInterface->setCurrentIndex(0);
    dnsStart->setObjectName(QStringLiteral("dnsPeepStart"));
    dnsStart->setCheckable(true);
    dnsStart->setEnabled(false);
    dnsAttribution->setObjectName(QStringLiteral("dnsPeepAttribution"));
    dnsAttribution->setToolTip(tr("Requires a separate eBPF helper installation and administrator authorization."));
    dnsStatus->setObjectName(QStringLiteral("dnsPeepStatus"));
    dnsStatus->setWordWrap(true);
    auto *clearDns = new QPushButton(tr("Clear"), this);
    clearDns->setObjectName(QStringLiteral("dnsPeepClear"));
    auto *exportDns = new QPushButton(tr("Export"), this);
    exportDns->setObjectName(QStringLiteral("dnsPeepExport"));
    auto *dnsPage = new QWidget(this);
    auto *dnsLayout = new QVBoxLayout(dnsPage);
    auto *dnsControls = new QWidget(dnsPage);
    auto *dnsControlLayout = new QHBoxLayout(dnsControls);
    dnsControlLayout->setContentsMargins(0, 0, 0, 0);
    dnsControlLayout->addWidget(dnsInterface);
    dnsControlLayout->addWidget(dnsStart);
    dnsControlLayout->addWidget(dnsAttribution);
    dnsControlLayout->addWidget(clearDns);
    dnsControlLayout->addWidget(exportDns);
    dnsLayout->addWidget(dnsStatus);
    dnsLayout->addWidget(dnsControls);
    dnsLayout->addWidget(dnsFilter);
    dnsLayout->addWidget(dnsTable);
    tabs->addTab(dnsPage, tr("DNS History"));
    setCentralWidget(tabs);
    connect(dnsFilter, &QLineEdit::textChanged, this, &MainWindow::updateDnsFilter);
    connect(dnsInterface, &QComboBox::currentIndexChanged, this, &MainWindow::updateDnsControls);
    connect(dnsStart, &QPushButton::toggled, this, [this](bool enabled) {
        if (enabled) startDnsCapture(); else stopDnsCapture();
        updateDnsControls();
    });
    connect(clearDns, &QPushButton::clicked, this, &MainWindow::clearDnsData);
    connect(exportDns, &QPushButton::clicked, this, &MainWindow::exportDnsData);
    dnsCaptureAvailable = trustedFile(QString::fromUtf8(NETACTVIEW_DNS_CAPTURE_PATH), true) &&
                          trustedFile(QString::fromUtf8(NETACTVIEW_DNS_POLICY_PATH), false);
    dnsAttributionAvailable =
        trustedFile(QString::fromUtf8(NETACTVIEW_DNS_ATTRIBUTION_PATH), true) &&
        trustedFile(QString::fromUtf8(NETACTVIEW_DNS_ATTRIBUTION_POLICY_PATH), false);
    connect(dnsCapture, &QProcess::stateChanged, this, [this] { updateDnsControls(); });
    connect(dnsAttributionProcess, &QProcess::stateChanged, this, [this] { updateDnsControls(); });
    dnsAttributionExpiryTimer.setInterval(1000);
    connect(&dnsAttributionExpiryTimer, &QTimer::timeout,
            this, &MainWindow::pruneDnsAttributionEvents);
    updateDnsControls();
    if (dnsInterface->count() <= 1)
        dnsStatus->setText(tr("No active network interfaces are available."));
    else if (!dnsCaptureAvailable)
        dnsStatus->setText(tr("Select an interface. Install the DNS capture helper from Edit before starting capture."));
    if (!dnsAttributionAvailable)
        dnsAttribution->setToolTip(tr("Install the optional DNS attribution helper from Edit first."));
    status->setWordWrap(true);
    statusBar()->addWidget(status, 1);

    auto *file = menuBar()->addMenu(tr("&File"));
    QAction *save = file->addAction(tr("Save"), this, [this] { saveData(false); }, QKeySequence::Save);
    file->addAction(tr("Save As..."), this, [this] { saveData(true); }, QKeySequence::SaveAs);
    file->addAction(tr("Quit"), this, &QWidget::close, QKeySequence::Quit);
    auto *edit = menuBar()->addMenu(tr("&Edit"));
    edit->addAction(tr("Copy selected rows"), this, [this, dnsPage] {
        copySelected(tabs->currentWidget() == dnsPage ? dnsTable : table);
    }, QKeySequence::Copy);
    auto *refreshAction = edit->addAction(tr("Refresh"), this, &MainWindow::refresh, QKeySequence::Refresh);
    autoRefreshAction = edit->addAction(tr("Automatic refresh"));
    autoRefreshAction->setCheckable(true);
    connect(autoRefreshAction, &QAction::toggled, this, [this](bool enabled) {
        if (enabled) timer->start(); else timer->stop();
    });
    caseAction = edit->addAction(tr("Case sensitive filter"));
    caseAction->setObjectName(QStringLiteral("caseSensitiveFilter"));
    caseAction->setCheckable(true);
    operatorsAction = edit->addAction(tr("Filter operators"));
    operatorsAction->setObjectName(QStringLiteral("filterOperators"));
    operatorsAction->setCheckable(true);
    operatorsAction->setChecked(true);
    connect(caseAction, &QAction::toggled, this, [this] { updateFilter(); });
    connect(operatorsAction, &QAction::toggled, this, [this] { updateFilter(); });
    helperAction = edit->addAction(tr("Authorize process details..."));
    helperAction->setObjectName(QStringLiteral("authorizeProcessDetails"));
    helperAction->setCheckable(true);
    connect(helperAction, &QAction::toggled, this, [this](bool enabled) {
        if (enabled) startHelper(); else stopHelper();
    });
    auto *installAction = edit->addAction(tr("Install privileged helper..."));
    installAction->setObjectName(QStringLiteral("installPrivilegedHelper"));
    connect(installAction, &QAction::triggered, this, &MainWindow::installHelper);
    auto *installDnsAction = edit->addAction(tr("Install DNS capture helper..."));
    installDnsAction->setObjectName(QStringLiteral("installDnsCaptureHelper"));
    connect(installDnsAction, &QAction::triggered, this, &MainWindow::installDnsCapture);
    auto *installDnsAttributionAction = edit->addAction(tr("Install DNS attribution helper..."));
    installDnsAttributionAction->setObjectName(QStringLiteral("installDnsAttributionHelper"));
    connect(installDnsAttributionAction, &QAction::triggered, this, &MainWindow::installDnsAttribution);
    dnsAction = edit->addAction(tr("Resolve host names"));
    dnsAction->setObjectName(QStringLiteral("resolveHostNames"));
    dnsAction->setCheckable(true);
    connect(dnsAction, &QAction::toggled, this, [this](bool enabled) {
        if (enabled) {
            if (auto *remoteHost = findChild<QAction *>(QStringLiteral("column10")))
                remoteHost->setChecked(true);
            scheduleHostLookups();
        } else {
            for (int id : std::as_const(hostnameRequests))
                QHostInfo::abortHostLookup(id);
            hostnameRequests.clear();
        }
        renderSnapshot();
    });
    auto *view = menuBar()->addMenu(tr("&View"));
    auto *themes = view->addMenu(tr("Color scheme"));
    auto *themeGroup = new QActionGroup(this);
    for (const auto &option : {qMakePair(tr("Follow system"), QStringLiteral("system")),
                               qMakePair(tr("Light"), QStringLiteral("light")),
                               qMakePair(tr("Dark"), QStringLiteral("dark"))}) {
        QAction *action = themes->addAction(option.first);
        action->setObjectName(QStringLiteral("theme-") + option.second);
        action->setCheckable(true);
        themeGroup->addAction(action);
        action->setChecked(theme->preference() == option.second);
        connect(action, &QAction::triggered, this, [this, option] { theme->setPreference(option.second); });
    }
    closedAction = view->addAction(tr("Closed connections"));
    closedAction->setObjectName(QStringLiteral("showClosed"));
    closedAction->setCheckable(true);
    closedAction->setChecked(true);
    unestablishedAction = view->addAction(tr("Not established connections"));
    unestablishedAction->setObjectName(QStringLiteral("showUnestablished"));
    unestablishedAction->setCheckable(true);
    unestablishedAction->setChecked(true);
    colorsAction = view->addAction(tr("Color highlight"));
    colorsAction->setObjectName(QStringLiteral("showColors"));
    colorsAction->setCheckable(true);
    portNamesAction = view->addAction(tr("Port names"));
    portNamesAction->setCheckable(true);
    portNamesAction->setObjectName(QStringLiteral("showPortNames"));
    connect(closedAction, &QAction::toggled, this, [this] { renderSnapshot(); });
    connect(colorsAction, &QAction::toggled, this, [this] { renderSnapshot(); });
    connect(portNamesAction, &QAction::toggled, this, [this] { renderSnapshot(); });
    connect(unestablishedAction, &QAction::toggled, this, [this](bool enabled) {
        static_cast<ConnectionFilter *>(proxy)->setShowUnestablished(enabled);
    });
    auto *columns = view->addMenu(tr("Columns"));
    for (int col = 0; col < headers.size(); ++col) {
        QAction *action = columns->addAction(headers[col]);
        action->setObjectName(QStringLiteral("column%1").arg(col));
        action->setCheckable(true);
        action->setChecked(!table->isColumnHidden(col));
        connect(action, &QAction::toggled, this, [this, col](bool enabled) {
            table->setColumnHidden(col, !enabled);
            static_cast<ConnectionFilter *>(proxy)->columnsChanged();
        });
    }
    auto *help = menuBar()->addMenu(tr("&Help"));
    auto *dnsHelp = help->addAction(tr("DNS History"));
    dnsHelp->setObjectName(QStringLiteral("dnsHistoryHelp"));
    connect(dnsHelp, &QAction::triggered, this, [this] {
        QMessageBox::information(this, tr("DNS History help"),
            tr("DNS History records plaintext UDP and TCP DNS traffic on port 53 on the "
               "selected interface. Select the loopback interface to see queries to a local "
               "DNS stub. Encrypted DNS traffic cannot be decoded by this feature.\n\n"
               "Optional eBPF process attribution observes outgoing UDP port 53 packets across "
               "interfaces in the local network namespace. It requires a separate installation and administrator "
               "authorization. Its transient events are matched only against rows from the selected "
               "interface. It only labels a row when a unique matching query is observed; otherwise "
               "Process and PID remain Unknown. "
               "TCP queries are not attributed. Kernel BTF and tracing support are required; "
               "on containerized systems the PID may be from the host PID namespace. "
               "Even when attribution is available, a shared resolver such as systemd-resolved "
               "may appear instead of the original application. Short-lived sockets and encrypted "
               "DNS can also limit visibility. Uncertain results must not be guessed.\n\n"
               "Capture is off by default and requires the separately installed DNS capture "
               "helper and administrator authorization. History is held in memory and is only "
               "saved if you explicitly export it."));
    });
    connect(helper, &QProcess::readyReadStandardOutput, this, &MainWindow::readHelper);
    helperTimeout->setSingleShot(true);
    connect(helperTimeout, &QTimer::timeout, this, [this] {
        helperFailed(tr("The process helper did not respond in time."));
    });
    connect(helper, &QProcess::readyReadStandardError, this, [this] {
        const QString message = QString::fromLocal8Bit(helper->readAllStandardError()).trimmed();
        if (!message.isEmpty())
            helperWarning = message.left(2048);
    });
    connect(helper, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (helperAction->isChecked() && error != QProcess::Crashed)
            helperFailed(tr("Process helper error: %1").arg(helper->errorString()));
    });
    connect(helper, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this](int, QProcess::ExitStatus) {
        if (helperAction->isChecked())
            helperFailed(helperWarning.isEmpty() ? tr("Authorization was cancelled or the helper stopped.") : helperWarning);
    });
    connect(dnsCapture, &QProcess::readyReadStandardOutput, this, &MainWindow::readDnsCapture);
    connect(dnsAttributionProcess, &QProcess::readyReadStandardOutput,
            this, &MainWindow::readDnsAttribution);
    connect(dnsCapture, &QProcess::readyReadStandardError, this, [this] {
        const QString message = QString::fromLocal8Bit(dnsCapture->readAllStandardError()).trimmed();
        if (!message.isEmpty())
            dnsStatus->setText(tr("DNS capture error: %1").arg(message.left(2048)));
    });
    connect(dnsCapture, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (dnsStart->isChecked() && !stoppingDnsCapture && error != QProcess::Crashed)
            dnsCaptureFailed(tr("DNS capture error: %1").arg(dnsCapture->errorString()));
    });
    connect(dnsCapture, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this](int, QProcess::ExitStatus status) {
        if (dnsStart->isChecked() && !stoppingDnsCapture) {
            dnsCaptureFailed(status == QProcess::NormalExit
                                 ? tr("Authorization was cancelled or capture stopped.")
                                 : tr("DNS capture stopped unexpectedly."));
        }
    });
    connect(dnsAttributionProcess, &QProcess::readyReadStandardError, this, [this] {
        const QString message = QString::fromLocal8Bit(dnsAttributionProcess->readAllStandardError()).trimmed();
        if (!message.isEmpty()) {
            dnsAttributionWarning = (dnsAttributionWarning + QLatin1Char('\n') + message).trimmed().right(4096);
            if (dnsStart->isChecked())
                dnsStatus->setText(tr("eBPF helper: %1").arg(message.left(1024)));
        }
    });
    connect(dnsAttributionProcess, &QProcess::errorOccurred, this,
            [this](QProcess::ProcessError error) {
        if (dnsStart->isChecked() && !stoppingDnsCapture && error != QProcess::Crashed)
            dnsAttributionFailed(tr("Could not start the eBPF helper: %1")
                                     .arg(dnsAttributionProcess->errorString()));
    });
    connect(dnsAttributionProcess, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this](int, QProcess::ExitStatus) {
        if (dnsStart->isChecked() && !stoppingDnsCapture && dnsAttribution->isChecked()) {
            const QString message = dnsAttributionWarning.isEmpty()
                                        ? tr("The eBPF helper stopped unexpectedly.")
                                        : dnsAttributionWarning;
            dnsAttributionFailed(message);
        }
    });
    auto *toolbar = addToolBar(tr("Actions"));
    toolbar->addAction(save);
    toolbar->addAction(refreshAction);
    toolbar->addAction(autoRefreshAction);
    interval = new QComboBox(toolbar);
    interval->addItem(tr("4 seconds"), 4000);
    interval->addItem(tr("1 second"), 1000);
    interval->addItem(tr("250 milliseconds"), 250);
    interval->addItem(tr("64 milliseconds"), 64);
    interval->setCurrentIndex(1);
    toolbar->addWidget(interval);
    connect(interval, &QComboBox::currentIndexChanged, this, [this](int) {
        timer->setInterval(interval->currentData().toInt());
    });
    connect(timer, &QTimer::timeout, this, &MainWindow::refresh);
    connect(&watcher, &QFutureWatcher<ConnectionSnapshot>::finished, this, &MainWindow::showSnapshot);

    QSettings settings;
    restoreGeometry(settings.value(QStringLiteral("window/geometry")).toByteArray());
    table->horizontalHeader()->restoreState(settings.value(QStringLiteral("window/columns")).toByteArray());
    for (int col = 0; col < headers.size(); ++col) {
        QAction *action = columns->findChild<QAction *>(QStringLiteral("column%1").arg(col));
        action->setChecked(settings.value(QStringLiteral("columns/%1").arg(col), col != 9).toBool());
    }
    closedAction->setChecked(settings.value(QStringLiteral("view/closed"), true).toBool());
    unestablishedAction->setChecked(settings.value(QStringLiteral("view/unestablished"), true).toBool());
    colorsAction->setChecked(settings.value(QStringLiteral("view/colors"), false).toBool());
    portNamesAction->setChecked(settings.value(QStringLiteral("view/portNames"), false).toBool());
    caseAction->setChecked(settings.value(QStringLiteral("filter/caseSensitive"), false).toBool());
    operatorsAction->setChecked(settings.value(QStringLiteral("filter/operators"), true).toBool());
    filter->setText(settings.value(QStringLiteral("filter/text")).toString());
    const int intervalIndex = interval->findData(settings.value(QStringLiteral("refresh/interval"), 1000));
    if (intervalIndex >= 0)
        interval->setCurrentIndex(intervalIndex);
    savePath = settings.value(QStringLiteral("file/savePath")).toString();
    timer->setInterval(interval->currentData().toInt());
    autoRefreshAction->setChecked(settings.value(QStringLiteral("refresh/enabled"), true).toBool());
    if (settings.status() != QSettings::NoError) {
        qWarning() << "Unable to read settings:" << settings.fileName() << settings.status();
        QMessageBox::warning(this, tr("Settings error"), tr("Could not read application settings."));
    }
    refresh();
}

MainWindow::~MainWindow()
{
    timer->stop();
    {
        const QSignalBlocker blocker(helperAction);
        helperAction->setChecked(false);
    }
    for (int id : std::as_const(hostnameRequests))
        QHostInfo::abortHostLookup(id);
    stopHelper();
    stopDnsCapture();
    watcher.waitForFinished();
    nactv_net_free();
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    stopDnsCapture();
    QSettings settings;
    settings.setValue(QStringLiteral("window/geometry"), saveGeometry());
    settings.setValue(QStringLiteral("window/columns"), table->horizontalHeader()->saveState());
    for (int col = 0; col < headers.size(); ++col)
        settings.setValue(QStringLiteral("columns/%1").arg(col), !table->isColumnHidden(col));
    settings.setValue(QStringLiteral("view/closed"), closedAction->isChecked());
    settings.setValue(QStringLiteral("view/unestablished"), unestablishedAction->isChecked());
    settings.setValue(QStringLiteral("view/colors"), colorsAction->isChecked());
    settings.setValue(QStringLiteral("view/portNames"), portNamesAction->isChecked());
    settings.setValue(QStringLiteral("filter/caseSensitive"), caseAction->isChecked());
    settings.setValue(QStringLiteral("filter/operators"), operatorsAction->isChecked());
    settings.setValue(QStringLiteral("filter/text"), filter->text());
    settings.setValue(QStringLiteral("refresh/interval"), interval->currentData());
    settings.setValue(QStringLiteral("refresh/enabled"), autoRefreshAction->isChecked());
    settings.setValue(QStringLiteral("file/savePath"), savePath);
    settings.sync();
    if (settings.status() != QSettings::NoError)
        QMessageBox::warning(this, tr("Settings error"), tr("Could not save application settings."));
    QMainWindow::closeEvent(event);
}

void MainWindow::updateFilter()
{
    filterWarning->setVisible(!static_cast<ConnectionFilter *>(proxy)->setExpression(
        filter->text(), caseAction->isChecked(), operatorsAction->isChecked()));
}

void MainWindow::refresh()
{
    requestHelperSnapshot();
    if (!watcher.isRunning())
        watcher.setFuture(QtConcurrent::run(collectConnections));
}

void MainWindow::showSnapshot()
{
    lastSnapshot = watcher.result();
    if (lastSnapshot.statisticsValid)
        statisticsText = networkStatistics.update(lastSnapshot.bytesReceived, lastSnapshot.bytesSent,
                                                   historyClock.elapsed());
    else
        statisticsText.clear();
    updateHistory(lastSnapshot);
    scheduleHostLookups();
    renderSnapshot();
}

void MainWindow::updateHistory(const ConnectionSnapshot &snapshot)
{
    const qint64 now = historyClock.elapsed();
    QHash<QString, TrackedConnection> previous;
    for (const auto &entry : std::as_const(history)) {
        if (entry.closedAt < 0)
            previous.insert(entry.key, entry);
    }
    QHash<QString, int> occurrences;
    QVector<TrackedConnection> next;
    for (int i = 0; i < snapshot.rows.size(); ++i) {
        const QStringList &row = snapshot.rows[i];
        const QString inode = snapshot.inodes.value(i);
        const QString base = QStringList{row[0], row[1], row[2], row[4], row[5], inode}.join(QLatin1Char('|'));
        const QString key = base + QLatin1Char('|') + QString::number(occurrences[base]++);
        TrackedConnection entry = previous.take(key);
        if (entry.key.isEmpty()) {
            entry.key = key;
            entry.addedAt = firstSnapshot ? -1 : now;
        }
        entry.inode = inode;
        entry.row = row;
        next.append(entry);
    }
    const QStringList protocols{QStringLiteral("tcp"), QStringLiteral("udp"),
                                QStringLiteral("tcp6"), QStringLiteral("udp6")};
    for (TrackedConnection entry : std::as_const(history)) {
        if (entry.closedAt >= 0) {
            if (now - entry.closedAt < 3000)
                next.append(entry);
        } else if (previous.contains(entry.key)) {
            const int protocol = protocols.indexOf(entry.row.value(0));
            if (protocol >= 0 && (snapshot.report.protocol_errors[protocol] ||
                                  snapshot.report.malformed_lines[protocol])) {
                next.append(entry);
            } else {
                entry.closedAt = now;
                entry.row[3] = QStringLiteral("CLOSED");
                next.append(entry);
            }
        }
    }
    history = std::move(next);
    firstSnapshot = false;
}

void MainWindow::renderSnapshot()
{
    const ConnectionSnapshot &snapshot = lastSnapshot;
    QSet<QString> selected;
    for (const QModelIndex &index : table->selectionModel()->selectedRows())
        selected.insert(index.data(Qt::UserRole + 1).toString());
    table->setSortingEnabled(false);
    model->removeRows(0, model->rowCount());
    for (const TrackedConnection &entry : std::as_const(history)) {
        if (entry.closedAt >= 0 && !closedAction->isChecked())
            continue;
        QStringList row = entry.row;
        if (dnsAction->isChecked()) {
            row[9] = hostnames.value(row[1]);
            row[10] = hostnames.value(row[4]);
        }
        const auto info = privilegedProcesses.constFind(entry.inode);
        if (entry.closedAt < 0 && info != privilegedProcesses.cend()) {
            row[6] = info->pid;
            row[7] = info->name;
            row[8] = info->command;
        }
        if (portNamesAction->isChecked()) {
            const QStringList protocols{QStringLiteral("tcp"), QStringLiteral("udp"),
                                        QStringLiteral("tcp6"), QStringLiteral("udp6")};
            const int protocol = protocols.indexOf(row[0]);
            if (protocol >= 0) {
                for (int col : {2, 5}) {
                    bool ok = false;
                    const int port = row[col].toInt(&ok);
                    if (ok) {
                        char *display = get_full_port_text(protocol, port);
                        row[col] = QString::fromUtf8(display);
                        g_free(display);
                    }
                }
            }
        }
        QList<QStandardItem *> items;
        for (int col = 0; col < row.size(); ++col) {
            auto *item = new QStandardItem(row[col]);
            bool numeric = false;
            const qlonglong number = ((col == 2 || col == 5) ? entry.row[col] : row[col]).toLongLong(&numeric);
            item->setData((col == 2 || col == 5 || col == 6) && numeric
                              ? QVariant(number) : QVariant(row[col]), Qt::UserRole);
            item->setData(entry.key, Qt::UserRole + 1);
            if (colorsAction->isChecked() &&
                (entry.closedAt >= 0 || (entry.addedAt >= 0 && historyClock.elapsed() - entry.addedAt < 3000))) {
                item->setBackground(entry.closedAt >= 0 ? QColor(255, 215, 215) : QColor(215, 245, 215));
                item->setForeground(Qt::black);
            }
            items.append(item);
        }
        model->appendRow(items);
    }
    table->setSortingEnabled(true);
    for (int row = 0; row < proxy->rowCount(); ++row) {
        QModelIndex index = proxy->index(row, 0);
        if (selected.contains(index.data(Qt::UserRole + 1).toString()))
            table->selectionModel()->select(index, QItemSelectionModel::Select | QItemSelectionModel::Rows);
    }

    QStringList warnings;
    if (snapshot.report.proc_error)
        warnings << tr("Cannot read /proc: %1").arg(QString::fromLocal8Bit(std::strerror(snapshot.report.proc_error)));
    if (snapshot.report.inaccessible_processes)
        warnings << tr("Process details unavailable for %1 processes due to access errors or process changes.")
                        .arg(snapshot.report.inaccessible_processes);
    if (!helperWarning.isEmpty())
        warnings << helperWarning;
    if (!snapshot.statisticsWarning.isEmpty())
        warnings << snapshot.statisticsWarning;
    if (dnsAction->isChecked() && hostnameFailures)
        warnings << tr("Host lookup failed for %1 addresses.").arg(hostnameFailures);
    if (dnsAction->isChecked() && hostnameLimitReached)
        warnings << tr("Host lookup cache is full; additional lookups are paused.");
    const char *names[] = {"tcp", "udp", "tcp6", "udp6"};
    for (int i = 0; i < NC_PROTOCOLS_NUMBER; ++i) {
        if (snapshot.report.protocol_errors[i])
            warnings << tr("Cannot read /proc/net/%1: %2")
                            .arg(QString::fromLatin1(names[i]),
                                 QString::fromLocal8Bit(std::strerror(snapshot.report.protocol_errors[i])));
        if (snapshot.report.malformed_lines[i])
            warnings << tr("Ignored %1 malformed %2 entries")
                            .arg(snapshot.report.malformed_lines[i]).arg(QString::fromLatin1(names[i]));
    }
    status->setText(tr("%1 connections, %2 visible. Process details may be limited by permissions or namespaces.")
                        .arg(snapshot.rows.size()).arg(proxy->rowCount()) +
                    (statisticsText.isEmpty() ? QString() : QStringLiteral("  ") + statisticsText) +
                    (warnings.isEmpty() ? QString() : QStringLiteral("  ") + warnings.join(QStringLiteral("  "))));
    status->setToolTip(status->text());
}

void MainWindow::scheduleHostLookups()
{
    if (!dnsAction->isChecked())
        return;
    for (const QStringList &row : lastSnapshot.rows) {
        for (int column : {1, 4}) {
            const QString address = row[column];
            QHostAddress parsed;
            if (!parsed.setAddress(address) || hostnames.contains(address) || hostnameRequests.contains(address))
                continue;
            if (hostnames.size() + hostnameRequests.size() >= 1024) {
                hostnameLimitReached = true;
                return;
            }
            if (hostnameRequests.size() >= 16)
                return;
            const int id = QHostInfo::lookupHost(address, this, [this, address](const QHostInfo &info) {
                hostnameRequests.remove(address);
                if (!dnsAction->isChecked())
                    return;
                if (info.error() == QHostInfo::NoError)
                    hostnames.insert(address, info.hostName());
                else {
                    hostnames.insert(address, QString());
                    ++hostnameFailures;
                }
                scheduleHostLookups();
                renderSnapshot();
            });
            if (id < 0) {
                hostnames.insert(address, QString());
                ++hostnameFailures;
            } else {
                hostnameRequests.insert(address, id);
            }
        }
    }
}

void MainWindow::startHelper()
{
    const QString helperPath = QString::fromUtf8(NETACTVIEW_HELPER_PATH);
    if (!trustedFile(QStringLiteral("/usr/bin/pkexec"), true)) {
        helperFailed(tr("A trusted /usr/bin/pkexec is required. Install your distribution's polkit package."));
        return;
    }
    if (!trustedFile(helperPath, true) || !trustedFile(QString::fromUtf8(NETACTVIEW_POLICY_PATH), false)) {
        helperFailed(tr("The helper or policy is missing or untrusted. Use Edit > Install privileged helper."));
        return;
    }
    helperWarning.clear();
    helperOutput.clear();
    helperReady = false;
    helperPending = false;
    helperTimeout->stop();
    helper->start(QStringLiteral("/usr/bin/pkexec"), {helperPath});
}

void MainWindow::installHelper()
{
    const QByteArray sharunDir = qgetenv("SHARUN_DIR");
    const QString installer = QDir(QString::fromLocal8Bit(sharunDir))
                                  .filePath(QStringLiteral("shared/libexec/netactview-helper"));
    if (sharunDir.isEmpty() || !QFileInfo(installer).isExecutable()) {
        QMessageBox::warning(this, tr("Helper installation unavailable"),
                             tr("The bundled helper installer is only available in the AppImage."));
        return;
    }
    if (!trustedFile(QStringLiteral("/usr/bin/pkexec"), true)) {
        QMessageBox::warning(this, tr("Helper installation unavailable"),
                             tr("A trusted /usr/bin/pkexec is required. Install your distribution's polkit package."));
        return;
    }
    if (QMessageBox::question(this, tr("Install privileged helper"),
            tr("Install the bundled helper as root in %1 and its polkit policy in %2?\n\n"
               "Only proceed if you trust this AppImage. Administrator authentication is required. "
               "After installation, process details require separate authorization.")
                .arg(QString::fromUtf8(NETACTVIEW_HELPER_PATH), QString::fromUtf8(NETACTVIEW_POLICY_PATH)))
        != QMessageBox::Yes)
        return;
    auto directory = std::make_shared<QTemporaryDir>(QStringLiteral("/tmp/netactview-installer-XXXXXX"));
    QString stageError;
    const QString stagedInstaller = stageInstaller(installer, *directory, stageError);
    if (stagedInstaller.isEmpty()) {
        QMessageBox::warning(this, tr("Helper installation failed"),
                             tr("Could not prepare the installer: %1").arg(stageError));
        return;
    }
    auto *process = new QProcess(this);
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this, process, directory](int code, QProcess::ExitStatus status) {
        const QString error = QString::fromLocal8Bit(process->readAllStandardError()).trimmed().left(4096);
        if (status == QProcess::NormalExit && code == 0 &&
            trustedFile(QString::fromUtf8(NETACTVIEW_HELPER_PATH), true) &&
            trustedFile(QString::fromUtf8(NETACTVIEW_POLICY_PATH), false)) {
            QMessageBox::information(this, tr("Helper installed"),
                                     tr("Installation complete. Select Authorize process details to enable it."));
        } else {
            QMessageBox::warning(this, tr("Helper installation failed"),
                                 error.isEmpty() ? tr("Installation was cancelled or failed.") : error);
        }
        process->deleteLater();
    });
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            QMessageBox::warning(this, tr("Helper installation failed"), process->errorString());
            process->deleteLater();
        }
    });
    process->start(QStringLiteral("/usr/bin/pkexec"), {stagedInstaller, QStringLiteral("--install")});
}

void MainWindow::stopHelper()
{
    helperTimeout->stop();
    helperReady = false;
    helperPending = false;
    privilegedProcesses.clear();
    helperOutput.clear();
    if (helper->state() != QProcess::NotRunning) {
        helper->write("quit\n");
        helper->closeWriteChannel();
        if (!helper->waitForFinished(500)) {
            helper->kill();
            helper->waitForFinished(1000);
        }
    }
    renderSnapshot();
}

void MainWindow::startDnsCapture()
{
    if (dnsInterface->currentData().toString().isEmpty()) {
        dnsCaptureFailed(tr("Select a specific network interface."));
        return;
    }
    if (QMessageBox::question(this, tr("Start DNS History"),
            tr("DNS History will inspect plaintext UDP and TCP port 53 traffic on %1. "
               "Names and answers may reveal browsing activity. Capture is local and in memory. "
               "If enabled, the separately authorized eBPF helper also observes outgoing UDP "
               "port 53 packets across interfaces in the local network namespace. Unmatched "
               "observations are not saved. "
               "Encrypted DNS cannot be decrypted.\n\nContinue?")
                .arg(dnsInterface->currentText())) != QMessageBox::Yes) {
        const QSignalBlocker blocker(dnsStart);
        dnsStart->setChecked(false);
        return;
    }
    const QString capturePath = QString::fromUtf8(NETACTVIEW_DNS_CAPTURE_PATH);
    const QString policyPath = QString::fromUtf8(NETACTVIEW_DNS_POLICY_PATH);
    if (!trustedFile(QStringLiteral("/usr/bin/pkexec"), true)) {
        dnsCaptureFailed(tr("A trusted /usr/bin/pkexec is required. Install your distribution's polkit package."));
        return;
    }
    if (!trustedFile(capturePath, true) || !trustedFile(policyPath, false)) {
        dnsCaptureFailed(tr("The DNS capture helper or policy is missing or untrusted. Use Edit > Install DNS capture helper."));
        return;
    }
    dnsReady = false;
    dnsOutput.clear();
    dnsCaptureLaunched = false;
    dnsAttributionReady = false;
    dnsAttributionOutput.clear();
    dnsAttributionEvents.clear();
    if (dnsAttribution->isChecked()) {
        dnsAttributionExpiryTimer.start();
        const QString attributionPath = QString::fromUtf8(NETACTVIEW_DNS_ATTRIBUTION_PATH);
        dnsAttributionWarning.clear();
        const QString attributionPolicy = QString::fromUtf8(NETACTVIEW_DNS_ATTRIBUTION_POLICY_PATH);
        if (!trustedFile(attributionPath, true) || !trustedFile(attributionPolicy, false)) {
            dnsAttributionFailed(tr("The optional eBPF helper or policy is missing or untrusted."));
            launchDnsCapture();
            return;
        }
    }
    launchDnsCapture();
}

void MainWindow::startDnsAttribution()
{
    if (!dnsStart->isChecked() || !dnsReady || !dnsAttribution->isChecked() ||
        dnsAttributionReady || dnsAttributionProcess->state() != QProcess::NotRunning)
        return;
    const QString attributionPath = QString::fromUtf8(NETACTVIEW_DNS_ATTRIBUTION_PATH);
    dnsStatus->setText(tr("DNS capture is active. Waiting for separate eBPF authorization..."));
    dnsAttributionProcess->start(QStringLiteral("/usr/bin/pkexec"),
                                 {attributionPath, QStringLiteral("--trace")});
}

void MainWindow::launchDnsCapture()
{
    if (!dnsStart->isChecked() || dnsCaptureLaunched)
        return;
    const QString capturePath = QString::fromUtf8(NETACTVIEW_DNS_CAPTURE_PATH);
    dnsCaptureLaunched = true;
    dnsStatus->setText(dnsAttribution->isChecked() && !dnsAttributionReady
                           ? tr("Starting DNS capture; process attribution is Unknown.")
                           : tr("Waiting for administrator authorization..."));
    dnsCapture->start(QStringLiteral("/usr/bin/pkexec"),
                      {capturePath, QStringLiteral("--capture"), dnsInterface->currentData().toString()});
}

void MainWindow::stopDnsCapture()
{
    stoppingDnsCapture = true;
    dnsReady = false;
    dnsCaptureLaunched = false;
    dnsAttributionReady = false;
    dnsOutput.clear();
    dnsAttributionOutput.clear();
    dnsAttributionExpiryTimer.stop();
    dnsAttributionEvents.clear();
    stopDnsAttribution();
    if (dnsCapture->state() != QProcess::NotRunning) {
        dnsCapture->closeWriteChannel();
        if (!dnsCapture->waitForFinished(500)) {
            dnsCapture->kill();
            dnsCapture->waitForFinished(1000);
        }
    }
    dnsStatus->setText(tr("Capture stopped. No DNS packets are recorded."));
    stoppingDnsCapture = false;
    updateDnsControls();
}

void MainWindow::updateDnsControls()
{
    const bool running = dnsStart->isChecked() ||
                         dnsCapture->state() != QProcess::NotRunning ||
                         dnsAttributionProcess->state() != QProcess::NotRunning;
    dnsInterface->setEnabled(dnsInterface->count() > 1 && !running);
    dnsStart->setEnabled(running ||
                         (dnsCaptureAvailable && !dnsInterface->currentData().toString().isEmpty()));
    dnsAttribution->setEnabled(!running && dnsAttributionAvailable);
}

void MainWindow::stopDnsAttribution()
{
    dnsAttributionReady = false;
    if (dnsAttributionProcess->state() != QProcess::NotRunning) {
        dnsAttributionProcess->closeWriteChannel();
        if (!dnsAttributionProcess->waitForFinished(500)) {
            dnsAttributionProcess->kill();
            dnsAttributionProcess->waitForFinished(1000);
        }
    }
}

void MainWindow::dnsAttributionFailed(const QString &message)
{
    qWarning().noquote() << tr("DNS process attribution unavailable: %1").arg(message);
    {
        const QSignalBlocker blocker(dnsAttribution);
        dnsAttribution->setChecked(false);
    }
    dnsAttributionExpiryTimer.stop();
    dnsAttributionEvents.clear();
    stopDnsAttribution();
    dnsStatus->setText(tr("DNS capture continues; process attribution is Unknown: %1")
                           .arg(message.left(1024)));
}

void MainWindow::dnsCaptureFailed(const QString &message)
{
    qWarning().noquote() << tr("DNS capture failed: %1").arg(message);
    const QSignalBlocker blocker(dnsStart);
    dnsStart->setChecked(false);
    stopDnsCapture();
    dnsStatus->setText(tr("DNS capture stopped: %1").arg(message.left(2048)));
    QMessageBox::warning(this, tr("DNS capture failed"), message);
}

void MainWindow::installDnsCapture()
{
    const QByteArray sharunDir = qgetenv("SHARUN_DIR");
    const QString installer = QDir(QString::fromLocal8Bit(sharunDir))
                                  .filePath(QStringLiteral("shared/libexec/netactview-dns-capture"));
    if (sharunDir.isEmpty() || !QFileInfo(installer).isExecutable()) {
        QMessageBox::warning(this, tr("DNS capture installation unavailable"),
                             tr("The bundled DNS capture installer is only available in the AppImage."));
        return;
    }
    if (!trustedFile(QStringLiteral("/usr/bin/pkexec"), true)) {
        QMessageBox::warning(this, tr("DNS capture installation unavailable"),
                             tr("A trusted /usr/bin/pkexec is required. Install your distribution's polkit package."));
        return;
    }
    if (QMessageBox::question(this, tr("Install DNS capture helper"),
            tr("Install the bundled DNS capture helper as root in %1 and its polkit policy in %2?\n\n"
               "Capture is opt-in and requires a separate authorization. "
               "Only proceed if you trust this AppImage.")
                .arg(QString::fromUtf8(NETACTVIEW_DNS_CAPTURE_PATH),
                     QString::fromUtf8(NETACTVIEW_DNS_POLICY_PATH)))
        != QMessageBox::Yes)
        return;
    auto directory = std::make_shared<QTemporaryDir>(QStringLiteral("/tmp/netactview-dns-installer-XXXXXX"));
    QString stageError;
    const QString stagedInstaller = stageInstaller(installer, *directory, stageError,
                                                   QStringLiteral("netactview-dns-capture"));
    if (stagedInstaller.isEmpty()) {
        QMessageBox::warning(this, tr("DNS capture installation failed"),
                             tr("Could not prepare the installer: %1").arg(stageError));
        return;
    }
    auto *process = new QProcess(this);
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this, process, directory](int code, QProcess::ExitStatus status) {
        const QString error = QString::fromLocal8Bit(process->readAllStandardError()).trimmed().left(4096);
        if (status == QProcess::NormalExit && code == 0 &&
            trustedFile(QString::fromUtf8(NETACTVIEW_DNS_CAPTURE_PATH), true) &&
            trustedFile(QString::fromUtf8(NETACTVIEW_DNS_POLICY_PATH), false)) {
            dnsCaptureAvailable = true;
            updateDnsControls();
            dnsStatus->setText(tr("DNS capture helper installed. Select an interface and start capture."));
            QMessageBox::information(this, tr("DNS capture helper installed"),
                                     tr("Installation complete. DNS capture requires a separate authorization."));
        } else {
            QMessageBox::warning(this, tr("DNS capture installation failed"),
                                 error.isEmpty() ? tr("Installation was cancelled or failed.") : error);
        }
        process->deleteLater();
    });
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError) {
        QMessageBox::warning(this, tr("DNS capture installation failed"), process->errorString());
        process->deleteLater();
    });
    process->start(QStringLiteral("/usr/bin/pkexec"), {stagedInstaller, QStringLiteral("--install")});
}

void MainWindow::installDnsAttribution()
{
    const QByteArray sharunDir = qgetenv("SHARUN_DIR");
    const QString installer = QDir(QString::fromLocal8Bit(sharunDir))
                                  .filePath(QStringLiteral("shared/libexec/netactview-dns-attribution"));
    if (sharunDir.isEmpty() || !QFileInfo(installer).isExecutable()) {
        QMessageBox::warning(this, tr("DNS attribution installation unavailable"),
                             tr("The bundled eBPF helper installer is only available in the AppImage."));
        return;
    }
    if (!trustedFile(QStringLiteral("/usr/bin/pkexec"), true)) {
        QMessageBox::warning(this, tr("DNS attribution installation unavailable"),
                             tr("A trusted /usr/bin/pkexec is required. Install your distribution's polkit package."));
        return;
    }
    if (QMessageBox::question(this, tr("Install DNS attribution helper"),
            tr("Install the optional eBPF helper as root in %1 and its separate polkit policy in %2?\n\n"
               "When enabled, it observes outgoing UDP port 53 packets across interfaces in the local "
               "network namespace. DNS History displays packets from only the selected interface. "
               "Events are transient and "
               "used only for matching. Administrator authentication is required. Only proceed if "
               "you trust this AppImage.")
                .arg(QString::fromUtf8(NETACTVIEW_DNS_ATTRIBUTION_PATH),
                     QString::fromUtf8(NETACTVIEW_DNS_ATTRIBUTION_POLICY_PATH)))
        != QMessageBox::Yes)
        return;
    auto directory = std::make_shared<QTemporaryDir>(QStringLiteral("/tmp/netactview-dns-attribution-installer-XXXXXX"));
    QString stageError;
    const QString stagedInstaller = stageInstaller(installer, *directory, stageError,
                                                   QStringLiteral("netactview-dns-attribution"));
    if (stagedInstaller.isEmpty()) {
        QMessageBox::warning(this, tr("DNS attribution installation failed"),
                             tr("Could not prepare the installer: %1").arg(stageError));
        return;
    }
    auto *process = new QProcess(this);
    connect(process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this, process, directory](int code, QProcess::ExitStatus status) {
        const QString error = QString::fromLocal8Bit(process->readAllStandardError()).trimmed().left(4096);
        if (status == QProcess::NormalExit && code == 0 &&
            trustedFile(QString::fromUtf8(NETACTVIEW_DNS_ATTRIBUTION_PATH), true) &&
            trustedFile(QString::fromUtf8(NETACTVIEW_DNS_ATTRIBUTION_POLICY_PATH), false)) {
            dnsAttributionAvailable = true;
            updateDnsControls();
            dnsStatus->setText(tr("Optional eBPF attribution helper installed."));
            QMessageBox::information(this, tr("DNS attribution helper installed"),
                                     tr("Installation complete. Enable eBPF process attribution before starting DNS History."));
        } else {
            QMessageBox::warning(this, tr("DNS attribution installation failed"),
                                 error.isEmpty() ? tr("Installation was cancelled or failed.") : error);
        }
        process->deleteLater();
    });
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            QMessageBox::warning(this, tr("DNS attribution installation failed"), process->errorString());
            process->deleteLater();
        }
    });
    process->start(QStringLiteral("/usr/bin/pkexec"), {stagedInstaller, QStringLiteral("--install")});
}

void MainWindow::readDnsCapture()
{
    if (!dnsStart->isChecked()) {
        dnsCapture->readAllStandardOutput();
        return;
    }
    dnsOutput += dnsCapture->readAllStandardOutput();
    if (dnsOutput.size() > 1024 * 1024) {
        dnsCaptureFailed(tr("The DNS capture helper returned too much data."));
        return;
    }
    qsizetype newline;
    while ((newline = dnsOutput.indexOf('\n')) >= 0) {
        const QByteArray line = dnsOutput.left(newline);
        dnsOutput.remove(0, newline + 1);
        QJsonParseError error{};
        const QJsonDocument document = QJsonDocument::fromJson(line, &error);
        if (error.error != QJsonParseError::NoError || !document.isObject()) {
            dnsCaptureFailed(tr("The DNS capture helper returned invalid data."));
            return;
        }
        const QJsonObject object = document.object();
        if (object.value("ready").toBool()) {
            dnsReady = true;
            dnsStatus->setText(dnsAttributionReady
                                   ? tr("Capturing DNS traffic on %1 with optional process attribution.")
                                         .arg(dnsInterface->currentText())
                                   : tr("Capturing plaintext DNS traffic on %1.")
                                         .arg(dnsInterface->currentText()));
            startDnsAttribution();
            continue;
        }
        if (object.contains("dropped")) {
            dnsStatus->setText(tr("Capturing on %1. Dropped packets: %2.")
                                   .arg(dnsInterface->currentText())
                                   .arg(object.value("dropped").toDouble()));
            continue;
        }
        if (object.contains("warning")) {
            const int count = object.value("count").toInt();
            dnsStatus->setText(tr("Capture warning: %1 (%2 packets).")
                                   .arg(object.value("warning").toString().left(512)).arg(count));
            continue;
        }
        if (!dnsReady || !object.contains("name"))
            continue;
        if (dnsModel->rowCount() >= 4096)
            dnsModel->removeRow(0);
        const ushort type = object.value("type").toInt();
        QString typeName;
        switch (type) {
        case 1: typeName = QStringLiteral("A"); break;
        case 28: typeName = QStringLiteral("AAAA"); break;
        case 5: typeName = QStringLiteral("CNAME"); break;
        case 12: typeName = QStringLiteral("PTR"); break;
        case 2: typeName = QStringLiteral("NS"); break;
        default: typeName = QString::number(type); break;
        }
        auto *timeItem = new QStandardItem(QDateTime::currentDateTime().toString(Qt::ISODateWithMs));
        const QString key = dnsAttributionKey(object);
        bool timestampOk = false;
        const quint64 timestampNs = object.value("queryTimestampNs").toString().toULongLong(&timestampOk);
        timeItem->setData(key, Qt::UserRole);
        if (timestampOk)
            timeItem->setData(QVariant::fromValue<qulonglong>(timestampNs), Qt::UserRole + 1);
        dnsModel->appendRow({
            timeItem,
            new QStandardItem(object.value("transport").toString()),
            new QStandardItem(object.value("client").toString()),
            new QStandardItem(object.value("server").toString()),
            new QStandardItem(object.value("name").toString()),
            new QStandardItem(typeName),
            new QStandardItem(object.value("result").toString()),
            new QStandardItem(tr("Unknown")),
            new QStandardItem(tr("Unknown"))
        });
        if (!key.isEmpty() && timestampOk)
            attributeDnsRows(key);
    }
}

void MainWindow::readDnsAttribution()
{
    if (!dnsStart->isChecked() || !dnsAttribution->isChecked()) {
        dnsAttributionProcess->readAllStandardOutput();
        return;
    }
    dnsAttributionOutput += dnsAttributionProcess->readAllStandardOutput();
    if (dnsAttributionOutput.size() > 1024 * 1024) {
        dnsAttributionFailed(tr("The eBPF helper returned too much data."));
        return;
    }
    qsizetype newline;
    while ((newline = dnsAttributionOutput.indexOf('\n')) >= 0) {
        const QByteArray line = dnsAttributionOutput.left(newline);
        dnsAttributionOutput.remove(0, newline + 1);
        QJsonParseError error{};
        const QJsonDocument document = QJsonDocument::fromJson(line, &error);
        if (error.error != QJsonParseError::NoError || !document.isObject()) {
            dnsAttributionFailed(tr("The eBPF helper returned invalid data."));
            return;
        }
        const QJsonObject object = document.object();
        if (object.value("ready").toBool()) {
            dnsAttributionReady = true;
            dnsStatus->setText(tr("DNS capture and optional eBPF process attribution are active."));
            continue;
        }
        if (!dnsAttributionReady || !object.value("attribution").toBool())
            continue;
        bool timestampOk = false;
        const quint64 timestampNs =
            object.value("timestampNs").toString().toULongLong(&timestampOk);
        bool pidOk = false;
        const quint64 pid = object.value("pid").toString().toULongLong(&pidOk);
        const QString process = object.value("process").toString();
        const QString key = dnsAttributionKey(object);
        if (!timestampOk || !pidOk || pid == 0 || process.isEmpty() || key.isEmpty()) {
            dnsAttributionFailed(tr("The eBPF helper returned incomplete attribution metadata."));
            return;
        }
        pruneDnsAttributionEvents();
        auto &candidates = dnsAttributionEvents[key];
        const DnsAttributionCandidate candidate{
            QString::number(pid), process, timestampNs, historyClock.elapsed()};
        if (std::none_of(candidates.cbegin(), candidates.cend(), [&candidate](const auto &entry) {
                return entry.pid == candidate.pid && entry.process == candidate.process &&
                       entry.timestampNs == candidate.timestampNs;
            })) {
            if (candidates.size() >= 16 || dnsAttributionEvents.size() > 4096) {
                dnsAttributionFailed(tr("Too many eBPF events to match reliably."));
                return;
            }
            candidates.append(candidate);
        }
        attributeDnsRows(key);
    }
}

void MainWindow::pruneDnsAttributionEvents()
{
    const qint64 now = historyClock.elapsed();
    for (auto it = dnsAttributionEvents.begin(); it != dnsAttributionEvents.end();) {
        auto &events = it.value();
        events.erase(std::remove_if(events.begin(), events.end(), [now](const auto &entry) {
            return now - entry.receivedAtMs > 5000;
        }), events.end());
        if (events.isEmpty())
            it = dnsAttributionEvents.erase(it);
        else
            ++it;
    }
}

void MainWindow::attributeDnsRows(const QString &key)
{
    const auto found = dnsAttributionEvents.constFind(key);
    if (found == dnsAttributionEvents.cend())
        return;
    constexpr quint64 maxDifferenceNs = 100'000'000ULL;
    for (int row = 0; row < dnsModel->rowCount(); ++row) {
        const auto *timeItem = dnsModel->item(row, 0);
        if (!timeItem || timeItem->data(Qt::UserRole).toString() != key)
            continue;
        bool timestampOk = false;
        const quint64 queryTimestampNs =
            timeItem->data(Qt::UserRole + 1).toULongLong(&timestampOk);
        if (!timestampOk)
            continue;
        QSet<QString> matched;
        int matchingRows = 0;
        DnsAttributionCandidate attribution;
        for (const DnsAttributionCandidate &candidate : *found) {
            if (candidate.timestampNs <= queryTimestampNs &&
                queryTimestampNs - candidate.timestampNs <= maxDifferenceNs) {
                matched.insert(candidate.pid + QLatin1Char('|') + candidate.process);
                attribution = candidate;
            }
        }
        for (int otherRow = 0; otherRow < dnsModel->rowCount(); ++otherRow) {
            if (otherRow == row)
                continue;
            const auto *otherTime = dnsModel->item(otherRow, 0);
            if (!otherTime || otherTime->data(Qt::UserRole).toString() != key)
                continue;
            bool otherTimestampOk = false;
            const quint64 otherTimestamp =
                otherTime->data(Qt::UserRole + 1).toULongLong(&otherTimestampOk);
            const quint64 difference = otherTimestamp > queryTimestampNs
                                           ? otherTimestamp - queryTimestampNs
                                           : queryTimestampNs - otherTimestamp;
            if (otherTimestampOk && difference <= maxDifferenceNs)
                ++matchingRows;
        }
        if (matched.size() == 1 && matchingRows == 0) {
            dnsModel->item(row, 7)->setText(attribution.process);
            dnsModel->item(row, 8)->setText(attribution.pid);
        } else if (matched.size() > 1 || matchingRows > 0) {
            dnsModel->item(row, 7)->setText(tr("Unknown"));
            dnsModel->item(row, 8)->setText(tr("Unknown"));
        }
    }
}

void MainWindow::updateDnsFilter()
{
    dnsProxy->setFilterRegularExpression(QRegularExpression::escape(dnsFilter->text()));
}

void MainWindow::clearDnsData()
{
    dnsModel->removeRows(0, dnsModel->rowCount());
    dnsAttributionEvents.clear();
}

void MainWindow::exportDnsData()
{
    if (dnsProxy->rowCount() == 0) {
        QMessageBox::information(this, tr("Nothing to export"), tr("There are no DNS History rows to export."));
        return;
    }
    const QString name = QFileDialog::getSaveFileName(this, tr("Export DNS History"),
                                                       QString(), tr("CSV files (*.csv);;Text files (*.txt)"));
    if (name.isEmpty())
        return;
    QSaveFile file(name.endsWith(QStringLiteral(".txt"), Qt::CaseInsensitive) ||
                           name.endsWith(QStringLiteral(".csv"), Qt::CaseInsensitive)
                       ? name : name + QStringLiteral(".csv"));
    if (!file.open(QIODevice::WriteOnly)) {
        QMessageBox::critical(this, tr("Export failed"), file.errorString());
        return;
    }
    QTextStream out(&file);
    const bool csv = !file.fileName().endsWith(QStringLiteral(".txt"), Qt::CaseInsensitive);
    QStringList values;
    for (int col = 0; col < dnsProxy->columnCount(); ++col)
        values << (csv ? csvField(dnsModel->horizontalHeaderItem(col)->text())
                       : dnsModel->horizontalHeaderItem(col)->text());
    out << values.join(csv ? QLatin1Char(',') : QLatin1Char('\t')) << (csv ? "\r\n" : "\n");
    for (int row = 0; row < dnsProxy->rowCount(); ++row) {
        values.clear();
        for (int col = 0; col < dnsProxy->columnCount(); ++col) {
            const QString text = dnsProxy->index(row, col).data().toString();
            values << (csv ? csvField(text) : text);
        }
        out << values.join(csv ? QLatin1Char(',') : QLatin1Char('\t')) << (csv ? "\r\n" : "\n");
    }
    out.flush();
    if (out.status() != QTextStream::Ok || !file.commit())
        QMessageBox::critical(this, tr("Export failed"), file.errorString());
}

void MainWindow::helperFailed(const QString &message)
{
    qWarning().noquote() << tr("Process authorization failed: %1").arg(message);
    const QSignalBlocker blocker(helperAction);
    helperAction->setChecked(false);
    stopHelper();
    helperWarning = message;
    renderSnapshot();
    QMessageBox::warning(this, tr("Process authorization failed"), message);
}

void MainWindow::requestHelperSnapshot()
{
    if (helperReady && !helperPending) {
        privilegedProcesses.clear();
        if (helper->write("snapshot\n") != 9) {
            helperFailed(tr("Could not request process details: %1").arg(helper->errorString()));
            return;
        }
        helperPending = true;
        helperTimeout->start(10000);
    }
}

void MainWindow::readHelper()
{
    if (!helperAction->isChecked()) {
        helper->readAllStandardOutput();
        return;
    }
    helperOutput += helper->readAllStandardOutput();
    if (helperOutput.size() > 8 * 1024 * 1024) {
        helperFailed(tr("The process helper returned too much data."));
        return;
    }
    qsizetype newline;
    while ((newline = helperOutput.indexOf('\n')) >= 0) {
        const QByteArray line = helperOutput.left(newline);
        helperOutput.remove(0, newline + 1);
        QJsonParseError error{};
        const QJsonDocument document = QJsonDocument::fromJson(line, &error);
        if (error.error != QJsonParseError::NoError || !document.isObject()) {
            helperFailed(tr("The process helper returned an invalid response."));
            return;
        }
        const QJsonObject object = document.object();
        if (object.value("ready").toBool() && !helperReady) {
            helperReady = true;
            requestHelperSnapshot();
            continue;
        }
        if (!helperReady || !helperPending || !object.value("processes").isArray()) {
            helperFailed(object.value("error").toString(tr("The process helper returned an unexpected response.")));
            return;
        }
        QHash<QString, ProcessDetails> processes;
        for (const QJsonValue &value : object.value("processes").toArray()) {
            const QJsonObject entry = value.toObject();
            const QString inode = entry.value("inode").toString();
            if (!inode.isEmpty())
                processes.insert(inode, {entry.value("pid").toString(), entry.value("name").toString(),
                                         entry.value("command").toString()});
        }
        privilegedProcesses = std::move(processes);
        helperPending = false;
        helperTimeout->stop();
        helperWarning.clear();
        if (object.value("truncated").toBool())
            helperWarning = tr("Privileged process details were truncated.");
        if (object.value("commandsTruncated").toBool())
            helperWarning += tr(" Some command lines were shortened.");
        if (object.value("inaccessible").toInt() > 0)
            helperWarning += tr(" The helper could not inspect %1 processes.").arg(object.value("inaccessible").toInt());
        if (!object.value("enumerationError").toString().isEmpty())
            helperWarning += tr(" Process enumeration failed: %1").arg(object.value("enumerationError").toString());
        renderSnapshot();
    }
}

void MainWindow::saveData(bool ask)
{
    QString name = savePath;
    if (ask || name.isEmpty()) {
        QString selectedFilter;
        name = QFileDialog::getSaveFileName(this, tr("Save connections"), savePath,
                                             tr("CSV files (*.csv);;Text files (*.txt)"), &selectedFilter);
        if (!name.isEmpty() && QFileInfo(name).suffix().isEmpty())
            name += selectedFilter.contains(QStringLiteral("*.txt")) ? QStringLiteral(".txt") : QStringLiteral(".csv");
    }
    if (name.isEmpty())
        return;
    QSaveFile file(name);
    if (!file.open(QIODevice::WriteOnly)) {
        QMessageBox::critical(this, tr("Export failed"), file.errorString());
        return;
    }
    QTextStream out(&file);
    const bool csv = !name.endsWith(QStringLiteral(".txt"), Qt::CaseInsensitive);
    QStringList fields;
    for (const QString &header : headers)
        fields << (csv ? csvField(header) : header);
    out << fields.join(csv ? QLatin1Char(',') : QLatin1Char('\t')) << (csv ? "\r\n" : "\n");
    for (int row = 0; row < proxy->rowCount(); ++row) {
        fields.clear();
        for (int col = 0; col < proxy->columnCount(); ++col)
            fields << (csv ? csvField(proxy->index(row, col).data().toString())
                           : proxy->index(row, col).data().toString());
        out << fields.join(csv ? QLatin1Char(',') : QLatin1Char('\t')) << (csv ? "\r\n" : "\n");
    }
    out.flush();
    if (out.status() != QTextStream::Ok || !file.commit()) {
        QMessageBox::critical(this, tr("Export failed"), file.errorString());
    } else {
        savePath = name;
    }
}

void MainWindow::copySelected(QTableView *view)
{
    const QModelIndexList rows = view->selectionModel()->selectedRows();
    QStringList lines;
    for (const QModelIndex &index : rows) {
        QStringList values;
        for (int visual = 0; visual < view->horizontalHeader()->count(); ++visual) {
            const int col = view->horizontalHeader()->logicalIndex(visual);
            if (!view->isColumnHidden(col))
                values << index.siblingAtColumn(col).data().toString();
        }
        lines << values.join(QLatin1Char('\t'));
    }
    QApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
}

void MainWindow::copyColumn(QTableView *view, int column)
{
    QStringList values;
    for (const QModelIndex &index : view->selectionModel()->selectedRows())
        values << index.siblingAtColumn(column).data().toString();
    QApplication::clipboard()->setText(values.join(QLatin1Char('\n')));
}

void MainWindow::contextMenu(QTableView *view, const QPoint &position)
{
    const QModelIndex index = view->indexAt(position);
    if (!index.isValid())
        return;
    if (!view->selectionModel()->isRowSelected(index.row(), QModelIndex()))
        view->selectRow(index.row());
    QMenu menu(this);
    menu.addAction(tr("Copy selected rows"), this, [this, view] { copySelected(view); });
    menu.addAction(tr("Copy column"), this, [this, view, column = index.column()] {
        copyColumn(view, column);
    });
    if (view == table)
        addConnectionFilterActions(menu, index);
    menu.exec(view->viewport()->mapToGlobal(position));
}

void MainWindow::addConnectionFilterActions(QMenu &menu, const QModelIndex &index)
{
    auto addFilter = [this, index](bool negate) {
        QStringList terms;
        for (const QModelIndex &row : table->selectionModel()->selectedRows()) {
            QString value = proxy->index(row.row(), index.column()).data().toString();
            if (value.isEmpty())
                continue;
            value.replace(QStringLiteral("\""), QStringLiteral("\"\""));
            const QString quoted = QLatin1Char('"') + value + QLatin1Char('"');
            if (!terms.contains(quoted))
                terms << quoted;
        }
        if (terms.isEmpty())
            return;
        QString current = filter->text();
        if (!operatorsAction->isChecked() && !current.isEmpty()) {
            const QByteArray text = current.toUtf8();
            Filter *plain = ParseFilterNoOperators(text.constData());
            char *printed = PrintFilter(plain);
            current = QString::fromUtf8(printed);
            g_free(printed);
            FreeFilter(plain);
        }
        const QString group = (negate ? QStringLiteral("!(") : QStringLiteral("(")) +
                              terms.join(QStringLiteral(" OR ")) + QLatin1Char(')');
        const QString combined = current.isEmpty() ? group : QLatin1Char('(') + current + QStringLiteral(") ") + group;
        if (combined.size() > filter->maxLength()) {
            QMessageBox::warning(this, tr("Filter too long"), tr("The selected values exceed the filter length limit."));
            return;
        }
        operatorsAction->setChecked(true);
        filter->setText(combined);
    };
    menu.addAction(tr("Filter in"), this, [addFilter] { addFilter(false); });
    menu.addAction(tr("Filter out"), this, [addFilter] { addFilter(true); });
}
