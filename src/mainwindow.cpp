// SPDX-License-Identifier: GPL-2.0-or-later
#include "mainwindow.h"
#include "bandwidth.h"
#include "csv.h"
#include "helpdialog.h"
#include "installer.h"
#include "registration.h"
#include "security.h"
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
#include <QDockWidget>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFile>
#include <QFileInfo>
#include <QGroupBox>
#include <QHeaderView>
#include <QPushButton>
#include <QTabWidget>
#include <QNetworkInterface>
#include <QHostAddress>
#include <QHostInfo>
#include <QIcon>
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
#include <QSharedPointer>
#include <QSortFilterProxyModel>
#include <QStandardItemModel>
#include <QStatusBar>
#include <QPainter>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QStyledItemDelegate>
#include <QTableView>
#include <QTemporaryDir>
#include <QTreeView>
#include <QTextStream>
#include <QTimer>
#include <QToolBar>
#include <QToolButton>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QtConcurrentRun>
#include <algorithm>
#include <cstring>
#include <limits>
#include <memory>
#include <utility>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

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
    QObject::tr("Local Host"), QObject::tr("Remote Host"), QObject::tr("Socket"),
    QObject::tr("Sent to IP"), QObject::tr("Received from IP")
};
}

QList<QPair<QString, QString>> activeInterfaces()
{
    QList<QPair<QString, QString>> result;
    for (const auto &interface : QNetworkInterface::allInterfaces()) {
        if (!(interface.flags() & QNetworkInterface::IsUp))
            continue;
        result.append({interface.humanReadableName().isEmpty()
                           ? interface.name() : interface.humanReadableName() + " (" + interface.name() + ")",
                       interface.name()});
    }
    return result;
}

enum class InterfaceUpdate { Unchanged, Updated, SelectionRemoved };

InterfaceUpdate updateInterfaces(QComboBox *combo, const QList<QPair<QString, QString>> &interfaces,
                                 int missingIndex)
{
    bool unchanged = combo->count() == interfaces.size() + 1;
    for (int i = 0; unchanged && i < interfaces.size(); ++i)
        unchanged = combo->itemText(i + 1) == interfaces[i].first &&
                    combo->itemData(i + 1).toString() == interfaces[i].second;
    if (unchanged)
        return InterfaceUpdate::Unchanged;
    const QString selected = combo->currentData().toString();
    const QSignalBlocker blocker(combo);
    while (combo->count() > 1)
        combo->removeItem(1);
    for (const auto &interface : interfaces)
        combo->addItem(interface.first, interface.second);
    const int index = combo->findData(selected);
    combo->setCurrentIndex(index >= 0 ? index : missingIndex);
    return index < 0 && !selected.isEmpty() ? InterfaceUpdate::SelectionRemoved : InterfaceUpdate::Updated;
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

class ActivityFilter : public QSortFilterProxyModel
{
public:
    using QSortFilterProxyModel::QSortFilterProxyModel;
    void setGrouped(bool enabled)
    {
        grouped = enabled;
        updateOrder();
    }

    void updateOrder()
    {
        latestByProcess.clear();
        if (grouped && sourceModel()) {
            for (int row = 0; row < sourceModel()->rowCount(); ++row) {
                if (filterAcceptsRow(row, QModelIndex()))
                    latestByProcess[processKey(row)] = row;
            }
        }
        invalidate();
        sort(0, Qt::AscendingOrder);
    }

    void setOptions(const QStringList &selected, const QString &text)
    {
        protocols = selected;
        excluded.clear();
        QString name;
        bool escaped = false;
        auto addName = [this, &name] {
            const QString trimmed = name.trimmed();
            if (!trimmed.isEmpty()) excluded.insert(trimmed);
            name.clear();
        };
        for (QChar ch : text) {
            if (escaped) {
                name += ch;
                escaped = false;
            } else if (ch == QLatin1Char('\\')) {
                escaped = true;
            } else if (ch == QLatin1Char(',')) {
                addName();
            } else {
                name += ch;
            }
        }
        if (escaped) name += QLatin1Char('\\');
        addName();
        updateOrder();
    }

protected:
    bool lessThan(const QModelIndex &left, const QModelIndex &right) const override
    {
        if (grouped) {
            const int leftLatest = latestByProcess.value(processKey(left.row()), -1);
            const int rightLatest = latestByProcess.value(processKey(right.row()), -1);
            if (leftLatest != rightLatest)
                return leftLatest > rightLatest;
        }
        return left.row() > right.row();
    }

    bool filterAcceptsRow(int row, const QModelIndex &parent) const override
    {
        const QString value = sourceModel()->index(row, 1, parent).data().toString();
        const QModelIndex process = sourceModel()->index(row, 3, parent);
        return protocols.contains(value) &&
               (!process.data(Qt::UserRole).toBool() || !excluded.contains(process.data().toString()));
    }

private:
    QString processKey(int row) const
    {
        const QModelIndex process = sourceModel()->index(row, 3);
        return process.data(Qt::UserRole).toBool()
                   ? QStringLiteral("known:") + process.data().toString()
                   : QStringLiteral("unknown");
    }

    QStringList protocols;
    QSet<QString> excluded;
    QHash<QString, int> latestByProcess;
    bool grouped = false;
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

enum BandwidthColumn {
    BandwidthProcess, BandwidthPid, BandwidthUser, BandwidthInterface, BandwidthSent, BandwidthReceived,
    BandwidthTotalSent, BandwidthTotalReceived, BandwidthTraffic, BandwidthState, BandwidthProgram,
    BandwidthColumnCount
};
constexpr int TrafficReceivedRole = Qt::UserRole + 1;
constexpr int TrafficSentRole = Qt::UserRole + 2;
constexpr int BandwidthKeyRole = Qt::UserRole + 3;

// Draws a bar whose length is the row's total traffic relative to the busiest top-level
// row, split into received and sent parts, labelled with the share of all traffic.
class TrafficBarDelegate : public QStyledItemDelegate
{
public:
    TrafficBarDelegate(const quint64 *maximum, QObject *parent)
        : QStyledItemDelegate(parent), maximum(maximum) {}

    void paint(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const override
    {
        QStyleOptionViewItem base = option;
        initStyleOption(&base, index);
        const QString label = base.text;
        base.text.clear();
        const QWidget *widget = option.widget;
        QStyle *style = widget ? widget->style() : QApplication::style();
        style->drawControl(QStyle::CE_ItemViewItem, &base, painter, widget);
        const quint64 received = index.data(TrafficReceivedRole).toULongLong();
        const quint64 sent = index.data(TrafficSentRole).toULongLong();
        const QRect area = option.rect.adjusted(2, 3, -2, -3);
        if (*maximum > 0 && received + sent > 0 && area.width() > 0) {
            const double scale = static_cast<double>(area.width()) / static_cast<double>(*maximum);
            const int receivedWidth = static_cast<int>(received * scale + 0.5);
            const int sentWidth = std::max(1, static_cast<int>((received + sent) * scale + 0.5)) - receivedWidth;
            const QColor receivedColor = option.palette.color(QPalette::Highlight);
            QColor sentColor = receivedColor;
            sentColor.setAlpha(110);
            painter->save();
            painter->fillRect(QRect(area.left(), area.top(), receivedWidth, area.height()), receivedColor);
            if (sentWidth > 0)
                painter->fillRect(QRect(area.left() + receivedWidth, area.top(), sentWidth, area.height()), sentColor);
            painter->restore();
        }
        painter->save();
        painter->setPen(option.palette.color(option.state & QStyle::State_Selected
                                                 ? QPalette::HighlightedText : QPalette::Text));
        painter->drawText(option.rect.adjusted(4, 0, -4, 0), Qt::AlignRight | Qt::AlignVCenter, label);
        painter->restore();
    }

private:
    const quint64 *maximum;
};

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

bool trustedSessionLauncher()
{
    return trustedFile(QString::fromUtf8(NETACTVIEW_DNS_CAPTURE_PATH), true) &&
           trustedFile(QString::fromUtf8(NETACTVIEW_DNS_POLICY_PATH), false);
}

QString dnsAttributionKey(const QJsonObject &object)
{
    const QString transport = object.value(QStringLiteral("transport")).toString().toUpper();
    const QString client = object.value(QStringLiteral("client")).toString();
    const QString server = object.value(QStringLiteral("server")).toString();
    const QString name = object.value(QStringLiteral("name")).toString().toCaseFolded();
    const int port = object.value(QStringLiteral("serverPort")).toInt(-1);
    const int clientPort = object.value(QStringLiteral("clientPort")).toInt(-1);
    if ((transport != QLatin1String("UDP") && transport != QLatin1String("TCP")) ||
        client.isEmpty() || server.isEmpty() || port != 53 || clientPort <= 0 || clientPort > 65535)
        return {};
    if (transport == QLatin1String("TCP"))
        return QStringList{transport, client, QString::number(clientPort), server, QString::number(port)}
            .join(QLatin1Char('|'));
    const int recordClass = object.value(QStringLiteral("class")).toInt(-1);
    const int id = object.value(QStringLiteral("id")).toInt(-1);
    const int type = object.value(QStringLiteral("type")).toInt(-1);
    if (name.isEmpty() || recordClass < 0 || recordClass > 65535 ||
        id < 0 || id > 65535 || type < 0 || type > 65535)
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
    return QObject::tr("Received: %1 bytes (+%2); sent: %3 bytes (+%4).")
        .arg(QString::number(received - baseReceived), bandwidth::formatRate(receiveRate),
             QString::number(sent - baseSent), bandwidth::formatRate(sendRate));
}

MainWindow::MainWindow()
    : model(new QStandardItemModel(this)), proxy(new ConnectionFilter(this)),
      table(new QTableView(this)), filter(new QLineEdit(this)),
      status(new QLabel(this)), timer(new QTimer(this)), helperTimeout(new QTimer(this)),
      helper(new PrivilegedProcess(this)), dnsCapture(new PrivilegedProcess(this)),
      tabs(new QTabWidget(this)),
      dnsModel(new QStandardItemModel(this)), dnsProxy(new QSortFilterProxyModel(this)),
      dnsTable(new QTableView(this)), dnsFilter(new QLineEdit(this)),
      dnsInterface(new QComboBox(this)), dnsStart(new QPushButton(tr("Start capture"), this)),
      dnsAttribution(new QCheckBox(tr("Use eBPF process attribution"), this)),
      dnsStatus(new QLabel(tr("Capture stopped. No DNS packets are recorded."), this)),
      bandwidthMonitor(new PrivilegedProcess(this)), bandwidthModel(new QStandardItemModel(this)),
      bandwidthProxy(new QSortFilterProxyModel(this)), bandwidthTable(new QTreeView(this)),
      bandwidthFilter(new QLineEdit(this)), bandwidthInterface(new QComboBox(this)),
      bandwidthStart(new QPushButton(tr("Start monitoring"), this)),
      bandwidthGroup(new QCheckBox(tr("Group by program"), this)),
      bandwidthStatus(new QLabel(tr("Monitoring stopped."), this)),
      activityMonitor(new PrivilegedProcess(this)), activityModel(new QStandardItemModel(this)),
      installerSession(new PrivilegedProcess(this)),
      activityProxy(new ActivityFilter(this)), activityTable(new QTableView(this)),
      activityProtocols(new QToolButton(this)), activityExclusions(new QLineEdit(this)),
      activityStart(new QPushButton(tr("Start monitoring"), this)), activityStatus(new QLabel(this)),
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
    processDetailsDock = new QDockWidget(tr("Process details"), this);
    processDetailsDock->setObjectName(QStringLiteral("processDetailsDock"));
    processDetailsText = new QPlainTextEdit(processDetailsDock);
    processDetailsText->setObjectName(QStringLiteral("processDetailsText"));
    processDetailsText->setReadOnly(true);
    processDetailsDock->setWidget(processDetailsText);
    addDockWidget(Qt::RightDockWidgetArea, processDetailsDock);
    processDetailsDock->hide();
    table->horizontalHeader()->setStretchLastSection(true);
    table->horizontalHeader()->setSectionsMovable(true);
    table->setColumnHidden(9, true);
    filter->setPlaceholderText(tr("Filter (terms, OR, ! and parentheses)"));
    filter->setObjectName(QStringLiteral("filter"));
    filter->setMaxLength(1024);
    auto updateFilterColors = [this](const QPalette &palette) {
        filter->setStyleSheet(QStringLiteral("QLineEdit#filter { color: %1; background-color: %2; }")
                                 .arg(palette.color(QPalette::Text).name(),
                                      palette.color(QPalette::Base).name()));
    };
    connect(qApp, &QApplication::paletteChanged, this, updateFilterColors);
    updateFilterColors(qApp->palette());
    filterWarning = new QLabel(tr("Some filter characters were ignored; check the expression."), this);
    filterWarning->setVisible(false);
    connect(filter, &QLineEdit::textChanged, this, [this] { updateFilter(); });

    auto *connections = new QWidget(this);
    auto *layout = new QVBoxLayout(connections);
    securityOverview = new security::Overview([] {
        return trustedFile(QStringLiteral("/usr/bin/pkexec"), true) &&
               trustedSessionLauncher() &&
               trustedFile(QString::fromUtf8(NETACTVIEW_ACTIVITY_PATH), true) &&
               trustedFile(QString::fromUtf8(NETACTVIEW_ACTIVITY_POLICY_PATH), false);
    }, connections);
    layout->addWidget(securityOverview);
    layout->addWidget(filter);
    layout->addWidget(filterWarning);
    layout->addWidget(table);
    auto *activityGroup = new QGroupBox(tr("Brief activity alerts"), connections);
    auto *activityLayout = new QVBoxLayout(activityGroup);
    auto *activityControls = new QHBoxLayout;
    activityStart->setObjectName(QStringLiteral("activityStart"));
    activityStart->setCheckable(true);
    activityMonitor->setObjectName(QStringLiteral("activityMonitor"));
    activityProtocols->setObjectName(QStringLiteral("activityProtocols"));
    activityProtocols->setText(tr("Protocols"));
    activityProtocols->setPopupMode(QToolButton::InstantPopup);
    auto *activityProtocolMenu = new QMenu(activityProtocols);
    for (const QString &protocol : {QStringLiteral("TCP"), QStringLiteral("UDP"),
                                    QStringLiteral("ICMP"), QStringLiteral("ICMPv6")}) {
        QAction *action = activityProtocolMenu->addAction(protocol);
        action->setObjectName(QStringLiteral("activityProtocol") + protocol);
        action->setData(protocol);
        action->setCheckable(true);
        action->setChecked(true);
    }
    activityProtocols->setMenu(activityProtocolMenu);
    activityExclusions->setObjectName(QStringLiteral("activityExclusions"));
    activityExclusions->setPlaceholderText(tr("Exclude process names (comma-separated)"));
    activityExclusions->setMaxLength(1024);
    activityExclusions->setToolTip(tr("Exact, case-sensitive kernel process names (up to 15 bytes). "
                                      "Escape commas and backslashes with a backslash. "
                                      "Unknown processes cannot be excluded."));
    activityGroupByProcess = new QCheckBox(tr("Group by process"), activityGroup);
    activityGroupByProcess->setObjectName(QStringLiteral("activityGroupByProcess"));
    activityHealth = new QLabel(activityGroup);
    activityHealth->setObjectName(QStringLiteral("activityHealth"));
    auto *exportActivity = new QToolButton(activityGroup);
    exportActivity->setObjectName(QStringLiteral("activityExport"));
    exportActivity->setText(tr("Export"));
    exportActivity->setPopupMode(QToolButton::InstantPopup);
    auto *exportActivityMenu = new QMenu(exportActivity);
    auto *exportVisible = exportActivityMenu->addAction(tr("Export visible alerts..."));
    exportVisible->setObjectName(QStringLiteral("activityExportVisible"));
    auto *exportSelected = exportActivityMenu->addAction(tr("Export selected alerts..."));
    exportSelected->setObjectName(QStringLiteral("activityExportSelected"));
    exportActivity->setMenu(exportActivityMenu);
    connect(exportVisible, &QAction::triggered, this, [this] {
        exportTable(activityProxy, tr("Export brief activity alerts"), tr("There are no visible alerts to export."));
    });
    connect(exportSelected, &QAction::triggered, this, [this] {
        exportTable(activityProxy, tr("Export selected activity alerts"), tr("Select alerts to export."), activityTable);
    });
    auto *clearActivity = new QPushButton(tr("Clear"), activityGroup);
    clearActivity->setObjectName(QStringLiteral("activityClear"));
    activityControls->addWidget(activityStart);
    activityControls->addWidget(activityHealth);
    activityControls->addWidget(activityProtocols);
    activityControls->addWidget(activityExclusions, 1);
    activityControls->addWidget(activityGroupByProcess);
    activityControls->addWidget(exportActivity);
    activityControls->addWidget(clearActivity);
    activityLayout->addLayout(activityControls);
    activityStatus->setObjectName(QStringLiteral("activityStatus"));
    activityStatus->setWordWrap(true);
    activityLayout->addWidget(activityStatus);
    activityModel->setHorizontalHeaderLabels({tr("Received at"), tr("Protocol"), tr("Activity"), tr("Process"),
                                               tr("PID"), tr("Local"), tr("Remote"), tr("Duration")});
    activityProxy->setSourceModel(activityModel);
    activityTable->setModel(activityProxy);
    activityTable->setObjectName(QStringLiteral("activityTable"));
    activityTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    activityTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    activityTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    activityTable->horizontalHeader()->setStretchLastSection(true);
    activityTable->setMinimumHeight(140);
    activityLayout->addWidget(activityTable);
    layout->addWidget(activityGroup);
    connect(activityStart, &QPushButton::toggled, this, [this](bool enabled) {
        if (enabled) startActivity(); else stopActivity();
        updateActivityControls();
    });
    auto filterActivity = [this] {
        QStringList selected;
        for (const QAction *action : activityProtocols->menu()->actions())
            if (action->isChecked()) selected << action->data().toString();
        static_cast<ActivityFilter *>(activityProxy)->setOptions(selected, activityExclusions->text());
        updateActivityControls();
    };
    for (QAction *action : activityProtocolMenu->actions())
        connect(action, &QAction::toggled, this, filterActivity);
    connect(activityExclusions, &QLineEdit::textChanged, this, filterActivity);
    connect(activityGroupByProcess, &QCheckBox::toggled, this, [this](bool grouped) {
        static_cast<ActivityFilter *>(activityProxy)->setGrouped(grouped);
    });
    filterActivity();
    connect(clearActivity, &QPushButton::clicked, this, [this] {
        activityModel->removeRows(0, activityModel->rowCount());
        activityHistoryTruncated = false;
        if (!activityStart->isChecked()) {
            activityHookWarning.clear();
            activityLossWarning.clear();
        }
        updateActivityControls();
    });
    connect(activityMonitor, &PrivilegedProcess::readyReadStandardOutput, this, &MainWindow::readActivity);
    connect(activityMonitor, &PrivilegedProcess::readyReadStandardError, this, [this] {
        const QString message = QString::fromLocal8Bit(activityMonitor->readAllStandardError()).trimmed();
        if (!message.isEmpty()) activityError = message.right(2048);
    });
    connect(activityMonitor, &PrivilegedProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (activityStart->isChecked() && !stoppingActivity && error != QProcess::Crashed)
            activityFailed(tr("Activity monitor error: %1").arg(activityMonitor->errorString()));
    });
    connect(activityMonitor, qOverload<int, QProcess::ExitStatus>(&PrivilegedProcess::finished),
            this, [this](int, QProcess::ExitStatus) {
        if (activityStart->isChecked() && !stoppingActivity)
            activityFailed(activityError.isEmpty() ? tr("Authorization was cancelled or monitoring stopped.")
                                                   : activityError);
    });
    activityAvailable = trustedFile(QString::fromUtf8(NETACTVIEW_ACTIVITY_PATH), true) &&
                        trustedFile(QString::fromUtf8(NETACTVIEW_ACTIVITY_POLICY_PATH), false);
    updateActivityControls();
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
    for (QAbstractItemView *view : std::initializer_list<QAbstractItemView *>{table, activityTable, dnsTable, bandwidthTable}) {
        view->setContextMenuPolicy(Qt::CustomContextMenu);
        connect(view, &QTableView::customContextMenuRequested, this,
                [this, view](const QPoint &position) { contextMenu(view, position); });
    }
    dnsFilter->setObjectName(QStringLiteral("dnsPeepFilter"));
    dnsFilter->setPlaceholderText(tr("Search DNS names, addresses or answers"));
    dnsFilter->setMaxLength(1024);
    dnsInterface->setObjectName(QStringLiteral("dnsPeepInterface"));
    dnsInterface->addItem(tr("Select interface"), QString());
    for (const auto &interface : activeInterfaces())
        dnsInterface->addItem(interface.first, interface.second);
    dnsInterface->setCurrentIndex(0);
    dnsStart->setObjectName(QStringLiteral("dnsPeepStart"));
    dnsCapture->setObjectName(QStringLiteral("dnsCaptureProcess"));
    dnsStart->setCheckable(true);
    dnsStart->setEnabled(false);
    dnsAttribution->setObjectName(QStringLiteral("dnsPeepAttribution"));
    dnsAttribution->setToolTip(tr("Include optional eBPF attribution in the DNS capture authorization."));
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

    bandwidthModel->setHorizontalHeaderLabels({
        tr("Process"), tr("PID"), tr("User"), tr("Interface"), tr("Sent"), tr("Received"),
        tr("Total sent"), tr("Total received"), tr("Traffic"), tr("State"), tr("Program")
    });
    bandwidthModel->horizontalHeaderItem(BandwidthTraffic)->setToolTip(
        tr("Total traffic compared with the busiest row: received (solid) and sent (light). "
           "The percentage is the share of all traffic."));
    bandwidthProxy->setSourceModel(bandwidthModel);
    bandwidthProxy->setSortRole(Qt::UserRole);
    bandwidthProxy->setFilterCaseSensitivity(Qt::CaseInsensitive);
    bandwidthProxy->setFilterKeyColumn(-1);
    bandwidthProxy->setRecursiveFilteringEnabled(true);
    bandwidthProxy->setAutoAcceptChildRows(true);
    bandwidthTable->setModel(bandwidthProxy);
    bandwidthTable->setObjectName(QStringLiteral("bandwidthTable"));
    bandwidthTable->setSortingEnabled(true);
    bandwidthTable->sortByColumn(BandwidthTraffic, Qt::DescendingOrder);
    bandwidthTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    bandwidthTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    bandwidthTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    bandwidthTable->setUniformRowHeights(true);
    bandwidthTable->setAllColumnsShowFocus(true);
    bandwidthTable->header()->setStretchLastSection(true);
    bandwidthTable->setItemDelegateForColumn(BandwidthTraffic,
                                             new TrafficBarDelegate(&bandwidthMaximum, bandwidthTable));
    bandwidthMonitor->setObjectName(QStringLiteral("bandwidthMonitor"));
    bandwidthTable->setColumnWidth(BandwidthProcess, 220);
    bandwidthTable->setColumnWidth(BandwidthTraffic, 160);
    bandwidthGroup->setObjectName(QStringLiteral("bandwidthGroup"));
    bandwidthGroup->setToolTip(tr("Combine processes with the same program name and user into one row."));
    bandwidthSyncTimer.setSingleShot(true);
    bandwidthSyncTimer.setInterval(250);
    connect(&bandwidthSyncTimer, &QTimer::timeout, this, &MainWindow::syncBandwidthModel);
    connect(bandwidthGroup, &QCheckBox::toggled, this, [this] {
        bandwidthItems.clear();
        bandwidthModel->removeRows(0, bandwidthModel->rowCount());
        syncBandwidthModel();
    });
    bandwidthFilter->setObjectName(QStringLiteral("bandwidthFilter"));
    bandwidthFilter->setPlaceholderText(tr("Search processes, users or interfaces"));
    bandwidthFilter->setMaxLength(1024);
    bandwidthInterface->setObjectName(QStringLiteral("bandwidthInterface"));
    bandwidthInterface->addItem(tr("All active interfaces"), QStringLiteral("*"));
    for (int i = 1; i < dnsInterface->count(); ++i)
        bandwidthInterface->addItem(dnsInterface->itemText(i), dnsInterface->itemData(i));
    bandwidthStart->setObjectName(QStringLiteral("bandwidthStart"));
    bandwidthStart->setCheckable(true);
    bandwidthStatus->setObjectName(QStringLiteral("bandwidthStatus"));
    bandwidthStatus->setWordWrap(true);
    auto *clearBandwidth = new QPushButton(tr("Clear"), this);
    clearBandwidth->setObjectName(QStringLiteral("bandwidthClear"));
    auto *exportBandwidth = new QPushButton(tr("Export"), this);
    exportBandwidth->setObjectName(QStringLiteral("bandwidthExport"));
    auto *bandwidthPage = new QWidget(this);
    auto *bandwidthLayout = new QVBoxLayout(bandwidthPage);
    auto *bandwidthControls = new QWidget(bandwidthPage);
    auto *bandwidthControlLayout = new QHBoxLayout(bandwidthControls);
    bandwidthControlLayout->setContentsMargins(0, 0, 0, 0);
    bandwidthControlLayout->addWidget(bandwidthInterface);
    bandwidthControlLayout->addWidget(bandwidthStart);
    bandwidthControlLayout->addWidget(bandwidthGroup);
    bandwidthControlLayout->addWidget(clearBandwidth);
    bandwidthControlLayout->addWidget(exportBandwidth);
    bandwidthLayout->addWidget(bandwidthStatus);
    bandwidthLayout->addWidget(bandwidthControls);
    bandwidthLayout->addWidget(bandwidthFilter);
    bandwidthLayout->addWidget(bandwidthTable);
    tabs->addTab(bandwidthPage, tr("Process Bandwidth"));
    setCentralWidget(tabs);
    connect(bandwidthFilter, &QLineEdit::textChanged, this, [this](const QString &text) {
        bandwidthProxy->setFilterRegularExpression(QRegularExpression::escape(text));
    });
    connect(bandwidthInterface, &QComboBox::currentIndexChanged, this, &MainWindow::updateBandwidthControls);
    connect(bandwidthStart, &QPushButton::toggled, this, [this](bool enabled) {
        if (enabled) startBandwidth(); else stopBandwidth();
        updateBandwidthControls();
        if (!enabled) refreshMonitorInterfaces();
    });
    connect(clearBandwidth, &QPushButton::clicked, this, &MainWindow::clearBandwidthData);
    connect(exportBandwidth, &QPushButton::clicked, this, &MainWindow::exportBandwidth);
    connect(bandwidthMonitor, &PrivilegedProcess::stateChanged, this, [this] { updateBandwidthControls(); });
    connect(bandwidthMonitor, &PrivilegedProcess::readyReadStandardOutput, this, &MainWindow::readBandwidth);
    connect(bandwidthMonitor, &PrivilegedProcess::readyReadStandardError, this, [this] {
        const QString message = QString::fromLocal8Bit(bandwidthMonitor->readAllStandardError()).trimmed();
        if (!message.isEmpty()) {
            bandwidthError = message.right(2048);
            qWarning().noquote() << tr("Bandwidth helper: %1").arg(bandwidthError);
        }
    });
    connect(bandwidthMonitor, &PrivilegedProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (bandwidthStart->isChecked() && !stoppingBandwidth && error != QProcess::Crashed)
            bandwidthFailed(tr("Bandwidth monitor error: %1").arg(bandwidthMonitor->errorString()));
    });
    connect(bandwidthMonitor, qOverload<int, QProcess::ExitStatus>(&PrivilegedProcess::finished),
            this, [this](int, QProcess::ExitStatus status) {
        if (bandwidthStart->isChecked() && !stoppingBandwidth) {
            bandwidthFailed(!bandwidthError.isEmpty() ? bandwidthError : status == QProcess::NormalExit
                                ? tr("Authorization was cancelled or monitoring stopped.")
                                : tr("Bandwidth monitoring stopped unexpectedly."));
        }
    });
    bandwidthAvailable = trustedFile(QString::fromUtf8(NETACTVIEW_BANDWIDTH_PATH), true) &&
                         trustedFile(QString::fromUtf8(NETACTVIEW_BANDWIDTH_POLICY_PATH), false);
    updateBandwidthControls();
    if (!bandwidthAvailable)
        bandwidthStatus->setText(tr("Use Edit > Install or update privileged helpers before starting monitoring."));
    connect(dnsFilter, &QLineEdit::textChanged, this, &MainWindow::updateDnsFilter);
    connect(dnsInterface, &QComboBox::currentIndexChanged, this, &MainWindow::updateDnsControls);
    connect(dnsStart, &QPushButton::toggled, this, [this](bool enabled) {
        if (enabled) startDnsCapture(); else stopDnsCapture();
        updateDnsControls();
        if (!enabled) refreshMonitorInterfaces();
    });
    connect(clearDns, &QPushButton::clicked, this, &MainWindow::clearDnsData);
    connect(exportDns, &QPushButton::clicked, this, &MainWindow::exportDnsData);
    dnsCaptureAvailable = trustedFile(QString::fromUtf8(NETACTVIEW_DNS_CAPTURE_PATH), true) &&
                          trustedFile(QString::fromUtf8(NETACTVIEW_DNS_POLICY_PATH), false);
    connect(dnsCapture, &PrivilegedProcess::stateChanged, this, [this] { updateDnsControls(); });
    auto *interfacesTimer = new QTimer(this);
    interfacesTimer->setObjectName(QStringLiteral("monitorInterfacesTimer"));
    interfacesTimer->setInterval(2000);
    connect(interfacesTimer, &QTimer::timeout, this, &MainWindow::refreshMonitorInterfaces);
    interfacesTimer->start();
    connect(tabs, &QTabWidget::currentChanged, this, [this, dnsPage, bandwidthPage](int) {
        if (tabs->currentWidget() == dnsPage || tabs->currentWidget() == bandwidthPage)
            refreshMonitorInterfaces();
    });
    dnsAttributionExpiryTimer.setInterval(1000);
    connect(&dnsAttributionExpiryTimer, &QTimer::timeout,
            this, &MainWindow::pruneDnsAttributionEvents);
    updateDnsControls();
    if (dnsInterface->count() <= 1)
        dnsStatus->setText(tr("No active network interfaces are available."));
    else if (!dnsCaptureAvailable)
        dnsStatus->setText(tr("Use Edit > Install or update privileged helpers before starting capture."));
    status->setWordWrap(true);
    statusBar()->addWidget(status, 1);

    auto *file = menuBar()->addMenu(tr("&File"));
    QAction *save = file->addAction(tr("Save"), this, [this] { saveData(false); }, QKeySequence::Save);
    file->addAction(tr("Save As..."), this, [this] { saveData(true); }, QKeySequence::SaveAs);
    file->addAction(tr("Quit"), this, &QWidget::close, QKeySequence::Quit);
    auto *edit = menuBar()->addMenu(tr("&Edit"));
    edit->addAction(tr("Copy selected rows"), this, [this, dnsPage, bandwidthPage] {
        copySelected(tabs->currentWidget() == dnsPage ? static_cast<QAbstractItemView *>(dnsTable)
                     : tabs->currentWidget() == bandwidthPage ? static_cast<QAbstractItemView *>(bandwidthTable)
                     : table);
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
    helperAction = edit->addAction(tr("Authorize Connections process details..."));
    helperAction->setObjectName(QStringLiteral("authorizeProcessDetails"));
    helperAction->setCheckable(true);
    connect(helperAction, &QAction::toggled, this, [this](bool enabled) {
        if (enabled) startHelper(); else stopHelper();
    });
    auto *installAction = edit->addAction(tr("Install or update privileged helpers..."));
    installAction->setObjectName(QStringLiteral("installPrivilegedHelper"));
    connect(installAction, &QAction::triggered, this, &MainWindow::installHelpers);
    auto *installCheck = new QProcess(this);
    connect(edit, &QMenu::aboutToShow, this, [this, installAction, installCheck] {
        if (installCheck->state() != QProcess::NotRunning)
            return;
        const QByteArray sharunDir = qgetenv("SHARUN_DIR");
        const QString installer = QDir(QString::fromLocal8Bit(sharunDir))
                                      .filePath(QStringLiteral("shared/libexec/netactview-dns-history"));
        if (sharunDir.isEmpty() || !QFileInfo(installer).isExecutable()) {
            installAction->setText(tr("Install or update privileged helpers... (status unavailable)"));
            return;
        }
        if (!trustedFile(QString::fromUtf8(NETACTVIEW_DNS_CAPTURE_PATH), true) ||
            !trustedFile(QString::fromUtf8(NETACTVIEW_DNS_POLICY_PATH), false) ||
            !trustedFile(QString::fromUtf8(NETACTVIEW_HELPER_PATH), true) ||
            !trustedFile(QString::fromUtf8(NETACTVIEW_POLICY_PATH), false) ||
            !trustedFile(QString::fromUtf8(NETACTVIEW_BANDWIDTH_PATH), true) ||
            !trustedFile(QString::fromUtf8(NETACTVIEW_BANDWIDTH_POLICY_PATH), false) ||
            !trustedFile(QString::fromUtf8(NETACTVIEW_ACTIVITY_PATH), true) ||
            !trustedFile(QString::fromUtf8(NETACTVIEW_ACTIVITY_POLICY_PATH), false)) {
            installAction->setText(tr("Install or update privileged helpers... (missing or untrusted)"));
            return;
        }
        installAction->setText(tr("Install or update privileged helpers... (checking...)"));
        installCheck->start(installer, {QStringLiteral("--check-install")});
    });
    connect(installCheck, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [installAction](int code, QProcess::ExitStatus status) {
        installAction->setText(status != QProcess::NormalExit || (code != 0 && code != 2)
                                   ? tr("Install or update privileged helpers... (status unavailable)")
                                   : code == 0 ? tr("Install or update privileged helpers... (up to date)")
                                               : tr("Install or update privileged helpers... (update needed)"));
    });
    connect(installCheck, &QProcess::errorOccurred, this, [installAction](QProcess::ProcessError) {
        installAction->setText(tr("Install or update privileged helpers... (status unavailable)"));
    });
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
    auto *contents = help->addAction(tr("Contents"));
    contents->setObjectName(QStringLiteral("helpContents"));
    contents->setShortcut(QKeySequence::HelpContents);
    connect(contents, &QAction::triggered, this, [this] { showHelp(this, HelpTopic::Overview); });
    help->addSeparator();
    auto *connectionsHelp = help->addAction(tr("Connections"));
    connectionsHelp->setObjectName(QStringLiteral("connectionsHelp"));
    connect(connectionsHelp, &QAction::triggered, this, [this] { showHelp(this, HelpTopic::Connections); });
    auto *activityHelp = help->addAction(tr("Brief activity alerts"));
    activityHelp->setObjectName(QStringLiteral("activityHelp"));
    connect(activityHelp, &QAction::triggered, this, [this] { showHelp(this, HelpTopic::Activity); });
    auto *dnsHelp = help->addAction(tr("DNS History"));
    dnsHelp->setObjectName(QStringLiteral("dnsHistoryHelp"));
    connect(dnsHelp, &QAction::triggered, this, [this] { showHelp(this, HelpTopic::Dns); });
    auto *bandwidthHelp = help->addAction(tr("Process Bandwidth"));
    bandwidthHelp->setObjectName(QStringLiteral("bandwidthHelp"));
    connect(bandwidthHelp, &QAction::triggered, this, [this] { showHelp(this, HelpTopic::Bandwidth); });
    help->addSeparator();
    auto *about = help->addAction(tr("About"));
    about->setObjectName(QStringLiteral("aboutHelp"));
    connect(about, &QAction::triggered, this, [this] { showHelp(this, HelpTopic::About); });
    connect(helper, &PrivilegedProcess::readyReadStandardOutput, this, &MainWindow::readHelper);
    helperTimeout->setSingleShot(true);
    connect(helperTimeout, &QTimer::timeout, this, [this] {
        helperFailed(tr("The process helper did not respond in time."));
    });
    connect(helper, &PrivilegedProcess::readyReadStandardError, this, [this] {
        const QString message = QString::fromLocal8Bit(helper->readAllStandardError()).trimmed();
        if (!message.isEmpty())
            helperWarning = message.left(2048);
    });
    connect(helper, &PrivilegedProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (helperAction->isChecked() && error != QProcess::Crashed)
            helperFailed(tr("Process helper error: %1").arg(helper->errorString()));
    });
    connect(helper, qOverload<int, QProcess::ExitStatus>(&PrivilegedProcess::finished),
            this, [this](int, QProcess::ExitStatus) {
        if (helperAction->isChecked())
            helperFailed(helperWarning.isEmpty() ? tr("Authorization was cancelled or the helper stopped.") : helperWarning);
    });
    connect(installerSession, &PrivilegedProcess::sessionReady, this, [this] {
        installerDirectory.reset();
        dnsCaptureAvailable = trustedFile(QString::fromUtf8(NETACTVIEW_DNS_CAPTURE_PATH), true) &&
                              trustedFile(QString::fromUtf8(NETACTVIEW_DNS_POLICY_PATH), false);
        bandwidthAvailable = trustedFile(QString::fromUtf8(NETACTVIEW_BANDWIDTH_PATH), true) &&
                             trustedFile(QString::fromUtf8(NETACTVIEW_BANDWIDTH_POLICY_PATH), false);
        activityAvailable = trustedFile(QString::fromUtf8(NETACTVIEW_ACTIVITY_PATH), true) &&
                            trustedFile(QString::fromUtf8(NETACTVIEW_ACTIVITY_POLICY_PATH), false);
        updateDnsControls();
        updateBandwidthControls();
        updateActivityControls();
        QMessageBox::information(this, tr("Privileged session ready"),
                                 tr("The helper session is authorized and ready. Its helpers will remain "
                                    "available until NetActView closes."));
    });
    connect(installerSession, &PrivilegedProcess::sessionError, this, [this](const QString &message) {
        QMessageBox::warning(this, tr("Privileged session failed"), message);
        installerDirectory.reset();
    });
    connect(installerSession, qOverload<int, QProcess::ExitStatus>(&PrivilegedProcess::finished),
            this, [this](int, QProcess::ExitStatus) {
        installerDirectory.reset();
    });
    connect(dnsCapture, &PrivilegedProcess::readyReadStandardOutput, this, &MainWindow::readDnsCapture);
    connect(dnsCapture, &PrivilegedProcess::readyReadStandardError, this, [this] {
        const QString message = QString::fromLocal8Bit(dnsCapture->readAllStandardError()).trimmed();
        if (!message.isEmpty()) {
            dnsCaptureError = message.left(2048);
            if (!dnsReady)
                dnsStatus->setText(tr("DNS helper: %1").arg(dnsCaptureError));
        }
    });
    connect(dnsCapture, &PrivilegedProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (dnsStart->isChecked() && !stoppingDnsCapture && error != QProcess::Crashed)
            dnsCaptureFailed(tr("DNS capture error: %1").arg(dnsCapture->errorString()));
    });
    connect(dnsCapture, qOverload<int, QProcess::ExitStatus>(&PrivilegedProcess::finished),
            this, [this](int, QProcess::ExitStatus status) {
        if (dnsStart->isChecked() && !stoppingDnsCapture) {
            dnsCaptureFailed(!dnsCaptureError.isEmpty() ? dnsCaptureError : status == QProcess::NormalExit
                                 ? tr("Authorization was cancelled or capture stopped.")
                                 : tr("DNS capture stopped unexpectedly."));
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
    bandwidthGroup->setChecked(settings.value(QStringLiteral("bandwidth/groupByProgram"), false).toBool());
    activityGroupByProcess->setChecked(settings.value(QStringLiteral("activity/groupByProcess"), false).toBool());
    activityExclusions->setText(settings.value(QStringLiteral("activity/exclusions")).toString());
    if (settings.contains(QStringLiteral("activity/protocols"))) {
        const QStringList protocols = settings.value(QStringLiteral("activity/protocols")).toStringList();
        for (QAction *action : activityProtocols->menu()->actions())
            action->setChecked(protocols.contains(action->data().toString()));
    }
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
    securityOverview->stop();
    timer->stop();
    {
        const QSignalBlocker blocker(helperAction);
        helperAction->setChecked(false);
    }
    for (int id : std::as_const(hostnameRequests))
        QHostInfo::abortHostLookup(id);
    stopHelper();
    stopDnsCapture();
    stopBandwidth();
    stopActivity();
    PrivilegedProcess::shutdownSession();
    watcher.waitForFinished();
    nactv_net_free();
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    securityOverview->stop();
    stopDnsCapture();
    {
        const QSignalBlocker blocker(bandwidthStart);
        bandwidthStart->setChecked(false);
    }
    stopBandwidth();
    {
        const QSignalBlocker blocker(activityStart);
        activityStart->setChecked(false);
    }
    stopActivity();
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
    settings.setValue(QStringLiteral("bandwidth/groupByProgram"), bandwidthGroup->isChecked());
    settings.setValue(QStringLiteral("activity/groupByProcess"), activityGroupByProcess->isChecked());
    settings.setValue(QStringLiteral("activity/exclusions"), activityExclusions->text());
    QStringList activityProtocolNames;
    for (const QAction *action : activityProtocols->menu()->actions())
        if (action->isChecked()) activityProtocolNames << action->data().toString();
    settings.setValue(QStringLiteral("activity/protocols"), activityProtocolNames);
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
    if (securityOverview->monitoring()) {
        bool complete = lastSnapshot.report.proc_error == 0;
        for (int protocol = 0; protocol < NC_PROTOCOLS_NUMBER; ++protocol)
            complete = complete && lastSnapshot.report.protocol_errors[protocol] == 0 &&
                       lastSnapshot.report.malformed_lines[protocol] == 0;
        QList<QStringList> listenerRows;
        for (int row = 0; row < lastSnapshot.rows.size(); ++row) {
            if (lastSnapshot.rows[row].value(3) != QLatin1String("LISTEN")) continue;
            QStringList values = lastSnapshot.rows[row];
            const auto process = privilegedProcesses.constFind(lastSnapshot.inodes.value(row));
            if (process != privilegedProcesses.cend()) {
                values[6] = process->pid;
                values[7] = process->name;
            }
            listenerRows << values;
        }
        securityOverview->observeListeners(listenerRows, complete);
    }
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
        row << (entry.inode == QLatin1String("0") ? QString() : entry.inode)
            << QStringLiteral("-") << QStringLiteral("-");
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
            if (col == 11) {
                bool inodeOk = false;
                const qulonglong inode = row[col].toULongLong(&inodeOk);
                if (inodeOk)
                    item->setData(QVariant::fromValue(inode), Qt::UserRole);
                item->setToolTip(tr("Socket inode; identifiers may be reused after a socket closes."));
            }
            item->setData(entry.key, Qt::UserRole + 1);
            if (col == 0)
                item->setData(entry.closedAt >= 0, Qt::UserRole + 2);
            if (colorsAction->isChecked() &&
                (entry.closedAt >= 0 || (entry.addedAt >= 0 && historyClock.elapsed() - entry.addedAt < 3000))) {
                item->setBackground(entry.closedAt >= 0 ? QColor(255, 215, 215) : QColor(215, 245, 215));
                item->setForeground(Qt::black);
            }
            items.append(item);
        }
        model->appendRow(items);
    }
    updateConnectionTraffic();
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
    if (!trustedSessionLauncher()) {
        helperFailed(tr("The trusted DNS History session launcher is missing. Use Edit > Install or update privileged helpers."));
        return;
    }
    if (!trustedFile(helperPath, true) || !trustedFile(QString::fromUtf8(NETACTVIEW_POLICY_PATH), false)) {
        helperFailed(tr("The helper or policy is missing or untrusted. Use Edit > Install or update privileged helpers."));
        return;
    }
    helperWarning.clear();
    helperOutput.clear();
    helperReady = false;
    helperPending = false;
    helperTimeout->stop();
    helper->start(QStringLiteral("/usr/bin/pkexec"), {helperPath});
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
               "If enabled, eBPF process attribution also observes outgoing UDP "
               "port 53 packets and TCP port 53 socket ownership across interfaces in the local "
               "network namespace. Unmatched "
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
        dnsCaptureFailed(tr("The DNS helper or policy is missing or untrusted. Use Edit > Install or update privileged helpers."));
        return;
    }
    dnsReady = false;
    dnsOutput.clear();
    dnsAttributionReady = false;
    dnsAttributionEvents.clear();
    dnsCaptureError.clear();
    QStringList arguments{capturePath, QStringLiteral("--capture"), dnsInterface->currentData().toString()};
    if (dnsAttribution->isChecked()) {
        dnsAttributionExpiryTimer.start();
        arguments << QStringLiteral("--with-attribution");
    }
    dnsStatus->setText(tr("Waiting for the privileged helper session..."));
    dnsCapture->start(QStringLiteral("/usr/bin/pkexec"), arguments);
}

void MainWindow::stopDnsCapture()
{
    stoppingDnsCapture = true;
    dnsReady = false;
    dnsAttributionReady = false;
    dnsOutput.clear();
    dnsAttributionExpiryTimer.stop();
    dnsAttributionEvents.clear();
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
    const bool running = dnsStart->isChecked() || dnsCapture->state() != QProcess::NotRunning;
    dnsInterface->setEnabled(dnsInterface->count() > 1 && !running);
    dnsStart->setEnabled(running ||
                         (dnsCaptureAvailable && !dnsInterface->currentData().toString().isEmpty()));
    dnsAttribution->setEnabled(!running && dnsCaptureAvailable);
}

void MainWindow::refreshMonitorInterfaces()
{
    const auto interfaces = activeInterfaces();
    if (!dnsStart->isChecked() && dnsCapture->state() == QProcess::NotRunning) {
        const auto result = updateInterfaces(dnsInterface, interfaces, 0);
        if (result != InterfaceUpdate::Unchanged) {
            updateDnsControls();
            if (result == InterfaceUpdate::SelectionRemoved) {
                dnsStatus->setText(tr("The selected network interface is no longer available. Select an interface."));
            } else if (dnsInterface->count() <= 1 &&
                       (dnsStatus->text() == tr("Capture stopped. No DNS packets are recorded.") ||
                        dnsStatus->text() == tr("Use Edit > Install or update privileged helpers before starting capture."))) {
                dnsStatus->setText(tr("No active network interfaces are available."));
            } else if (dnsInterface->count() > 1 && dnsStatus->text() == tr("No active network interfaces are available.")) {
                dnsStatus->setText(dnsCaptureAvailable
                                       ? tr("Capture stopped. No DNS packets are recorded.")
                                       : tr("Use Edit > Install or update privileged helpers before starting capture."));
            }
        }
    }
    if (!bandwidthStart->isChecked() && bandwidthMonitor->state() == QProcess::NotRunning) {
        const auto result = updateInterfaces(bandwidthInterface, interfaces, -1);
        if (result != InterfaceUpdate::Unchanged)
            updateBandwidthControls();
        if (result == InterfaceUpdate::SelectionRemoved)
            bandwidthStatus->setText(tr("The selected network interface is no longer available. Select an interface."));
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
    dnsAttributionReady = false;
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

void MainWindow::installHelpers()
{
    const QByteArray sharunDir = qgetenv("SHARUN_DIR");
    const QString installer = QDir(QString::fromLocal8Bit(sharunDir))
                                  .filePath(QStringLiteral("shared/libexec/netactview-dns-history"));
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
    if (QMessageBox::question(this, tr("Install or update privileged helpers"),
            tr("Install or update the Connections, activity, DNS History and Process Bandwidth helpers, "
               "then keep one restricted privileged session open until NetActView closes?\n\n"
               "The session can launch only NetActView's listed helpers. Only proceed if you trust this AppImage."))
        != QMessageBox::Yes)
        return;
    installerDirectory = std::make_shared<QTemporaryDir>(QStringLiteral("/tmp/netactview-installer-XXXXXX"));
    QString stageError;
    const QString stagedInstaller = stageInstaller(installer, *installerDirectory, stageError,
                                                   QStringLiteral("netactview-dns-history"));
    if (stagedInstaller.isEmpty()) {
        installerDirectory.reset();
        QMessageBox::warning(this, tr("Helper installation failed"),
                             tr("Could not prepare the installer: %1").arg(stageError));
        return;
    }
    installerSession->startSession(stagedInstaller);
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
            dnsAttributionReady = dnsAttribution->isChecked() && object.value("attributionReady").toBool();
            dnsStatus->setText(dnsAttributionReady
                                   ? tr("Capturing DNS traffic on %1 with optional process attribution.")
                                         .arg(dnsInterface->currentText())
                                   : tr("Capturing plaintext DNS traffic on %1.")
                                         .arg(dnsInterface->currentText()));
            continue;
        }
        if (object.contains("attributionError")) {
            dnsAttributionFailed(object.value("attributionError").toString());
            continue;
        }
        if (object.value("attribution").toBool()) {
            if (dnsAttributionReady)
                readDnsAttribution(object);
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

void MainWindow::readDnsAttribution(const QJsonObject &object)
{
    bool timestampOk = false;
    const quint64 timestampNs = object.value("timestampNs").toString().toULongLong(&timestampOk);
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
        QString::number(pid), process, timestampNs, historyClock.elapsed(),
        object.value(QStringLiteral("snapshot")).toBool()};
    if (std::none_of(candidates.cbegin(), candidates.cend(), [&candidate](const auto &entry) {
            return entry.pid == candidate.pid && entry.process == candidate.process &&
                   (entry.timestampNs == candidate.timestampNs || (entry.snapshot && candidate.snapshot));
        })) {
        const int maxCandidates = key.startsWith(QLatin1String("TCP|")) ? 256 : 16;
        if (candidates.size() >= maxCandidates || dnsAttributionEvents.size() > 4096) {
            dnsAttributionFailed(tr("Too many eBPF events to match reliably."));
            return;
        }
        candidates.append(candidate);
    }
    attributeDnsRows(key);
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
        for (int otherRow = 0; !key.startsWith(QLatin1String("TCP|")) &&
                               otherRow < dnsModel->rowCount(); ++otherRow) {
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
    exportTable(dnsProxy, tr("Export DNS History"), tr("There are no DNS History rows to export."));
}

void MainWindow::exportTable(QSortFilterProxyModel *source, const QString &title, const QString &emptyMessage,
                             QAbstractItemView *selectedView)
{
    QList<int> rows;
    if (selectedView) {
        for (const QModelIndex &index : selectedView->selectionModel()->selectedRows())
            rows.append(index.row());
        std::sort(rows.begin(), rows.end());
    } else {
        for (int row = 0; row < source->rowCount(); ++row)
            rows.append(row);
    }
    if (rows.isEmpty()) {
        QMessageBox::information(this, tr("Nothing to export"), emptyMessage);
        return;
    }
    QList<QStringList> records;
    for (int row : std::as_const(rows)) {
        QStringList values;
        for (int col = 0; col < source->columnCount(); ++col)
            values << source->index(row, col).data().toString();
        records << values;
    }
    const QString name = QFileDialog::getSaveFileName(this, title,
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
    for (int col = 0; col < source->columnCount(); ++col) {
        const QString header = source->headerData(col, Qt::Horizontal).toString();
        values << (csv ? csvField(header) : header);
    }
    out << values.join(csv ? QLatin1Char(',') : QLatin1Char('\t')) << (csv ? "\r\n" : "\n");
    for (const QStringList &record : std::as_const(records)) {
        values.clear();
        for (const QString &text : record) {
            values << (csv ? csvField(text) : text);
        }
        out << values.join(csv ? QLatin1Char(',') : QLatin1Char('\t')) << (csv ? "\r\n" : "\n");
    }
    out.flush();
    if (out.status() != QTextStream::Ok || !file.commit())
        QMessageBox::critical(this, tr("Export failed"), file.errorString());
}

void MainWindow::startActivity()
{
    if (QMessageBox::question(this, tr("Start brief activity monitoring"),
            tr("Monitor TCP connection lifetimes and UDP and ICMP socket activity in this network "
               "namespace, including activity from other users? The helper reads addresses, ports "
               "and process names, but not packet contents. Records remain in memory. "
               "The first privileged feature started may request administrator authorization; the session ends "
               "when NetActView closes."))
        != QMessageBox::Yes) {
        const QSignalBlocker blocker(activityStart);
        activityStart->setChecked(false);
        return;
    }
    activityFailure.clear();
    if (!trustedFile(QStringLiteral("/usr/bin/pkexec"), true)) {
        activityFailed(tr("A trusted /usr/bin/pkexec is required."));
        return;
    }
    if (!trustedSessionLauncher()) {
        activityFailed(tr("The trusted DNS History session launcher is missing. Use Edit > Install or update privileged helpers."));
        return;
    }
    const QString path = QString::fromUtf8(NETACTVIEW_ACTIVITY_PATH);
    if (!trustedFile(path, true) ||
        !trustedFile(QString::fromUtf8(NETACTVIEW_ACTIVITY_POLICY_PATH), false)) {
        activityAvailable = false;
        activityFailed(tr("The activity helper or policy is missing or untrusted. "
                          "Use Edit > Install or update privileged helpers."));
        return;
    }
    activityReady = false;
    activityError.clear();
    activityOutput.clear();
    activityMonitor->start(QStringLiteral("/usr/bin/pkexec"), {path, QStringLiteral("--monitor")});
}

void MainWindow::stopActivity()
{
    stoppingActivity = true;
    if (activityMonitor->state() != QProcess::NotRunning) {
        activityMonitor->closeWriteChannel();
        if (!activityMonitor->waitForFinished(1000)) {
            activityMonitor->kill();
            activityMonitor->waitForFinished(1000);
            activityLossWarning = tr("The helper did not stop cleanly; alerts may be incomplete.");
        }
        readActivity();
        if (!activityOutput.isEmpty())
            activityLossWarning = tr("Some buffered activity was not processed; alerts may be incomplete.");
    }
    activityReady = false;
    activityOutput.clear();
    stoppingActivity = false;
    updateActivityControls();
}

void MainWindow::activityFailed(const QString &message)
{
    qWarning().noquote() << tr("Activity monitoring failed: %1").arg(message);
    activityFailure = message.left(2048);
    activityReady = false;
    activityOutput.clear();
    {
        const QSignalBlocker blocker(activityStart);
        activityStart->setChecked(false);
    }
    if (!stoppingActivity)
        stopActivity();
    QMessageBox::warning(this, tr("Activity monitoring failed"), message);
}

void MainWindow::updateActivityControls()
{
    const bool running = activityStart->isChecked() || activityMonitor->state() != QProcess::NotRunning;
    activityStart->setEnabled(running || activityAvailable);
    activityStart->setText(running ? tr("Stop monitoring") : tr("Start monitoring"));
    const bool incomplete = !activityHookWarning.isEmpty() || !activityLossWarning.isEmpty() ||
                            activityHistoryTruncated;
    activityHealth->setText(!running ? (activityFailure.isEmpty() ? tr("Stopped") : tr("Stopped: error"))
                                  : !activityReady ? tr("Starting")
                                  : incomplete ? tr("Warning: incomplete") : tr("Active"));
    QString state = running ? (activityReady ? tr("Monitoring") : tr("Waiting for authorization"))
                            : activityAvailable ? tr("Monitoring stopped")
                                                : tr("Use Edit > Install or update privileged helpers");
    state += tr(". %1 matching activity alerts in memory.").arg(activityProxy->rowCount());
    if (!activityFailure.isEmpty()) state += QLatin1Char(' ') + activityFailure;
    if (!activityHookWarning.isEmpty()) state += QLatin1Char(' ') + activityHookWarning;
    if (!activityLossWarning.isEmpty()) state += QLatin1Char(' ') + activityLossWarning;
    if (activityHistoryTruncated) state += QLatin1Char(' ') + tr("Oldest records are discarded.");
    activityStatus->setText(state);
    activityHealth->setToolTip(state);
}

void MainWindow::readActivity()
{
    if ((!activityStart->isChecked() && !stoppingActivity) || (stoppingActivity && !activityReady)) {
        activityMonitor->readAllStandardOutput();
        return;
    }
    activityOutput += activityMonitor->readAllStandardOutput();
    if (activityOutput.size() > 4 * 1024 * 1024) {
        activityFailed(tr("The activity helper returned too much data."));
        return;
    }
    qsizetype offset = 0, newline;
    int processed = 0;
    while (processed < 256 && (newline = activityOutput.indexOf('\n', offset)) >= 0) {
        if (newline - offset > 8192) {
            activityFailed(tr("The activity helper returned an oversized record."));
            return;
        }
        const QByteArray line = activityOutput.mid(offset, newline - offset);
        offset = newline + 1;
        ++processed;
        QJsonParseError error{};
        const QJsonDocument document = QJsonDocument::fromJson(line, &error);
        if (error.error != QJsonParseError::NoError || !document.isObject()) {
            activityFailed(tr("The activity helper returned invalid data."));
            return;
        }
        const QJsonObject object = document.object();
        const QString type = object.value(QStringLiteral("event")).toString();
        if (type == QLatin1String("ready") && !activityReady) {
            activityReady = true;
            continue;
        }
        if (!activityReady) {
            activityFailed(tr("The activity helper sent data before it was ready."));
            return;
        }
        if (type == QLatin1String("warning")) {
            const QString message = object.value(QStringLiteral("message")).toString().left(1024);
            if (message.isEmpty()) {
                activityFailed(tr("The activity helper returned an invalid warning."));
                return;
            }
            activityHookWarning = tr("Some activity may be missing: %1").arg(message);
            continue;
        }
        if (type == QLatin1String("loss")) {
            const qint64 kernel = object.value(QStringLiteral("kernel")).toInteger(-1);
            const qint64 pending = object.value(QStringLiteral("pending")).toInteger(-1);
            if (kernel < 0 || pending < 0) {
                activityFailed(tr("The activity helper returned invalid loss counters."));
                return;
            }
            activityLossWarning = tr("Some events were lost (kernel: %1, pending: %2); alerts may be incomplete.")
                                      .arg(kernel).arg(pending);
            continue;
        }
        const QString protocol = object.value(QStringLiteral("protocol")).toString();
        const QString direction = object.value(QStringLiteral("direction")).toString();
        const QString name = object.value(QStringLiteral("process")).toString();
        const QString local = object.value(QStringLiteral("local")).toString();
        const QString remote = object.value(QStringLiteral("remote")).toString();
        const qint64 pid = object.value(QStringLiteral("pid")).toInteger(-1);
        const qint64 localPort = object.value(QStringLiteral("localPort")).toInteger(-1);
        const qint64 remotePort = object.value(QStringLiteral("remotePort")).toInteger(-1);
        const qint64 duration = object.value(QStringLiteral("durationNs")).toInteger(-1);
        QHostAddress localAddress, remoteAddress;
        const bool tcp = protocol == QLatin1String("TCP");
        const bool validProtocol = tcp || protocol == QLatin1String("UDP") ||
                                   protocol == QLatin1String("ICMP") || protocol == QLatin1String("ICMPv6");
        if (type != QLatin1String("activity") || !validProtocol ||
            (tcp ? direction != QLatin1String("connection") && direction != QLatin1String("attempt")
                 : direction != QLatin1String("sent") && direction != QLatin1String("received")) ||
            pid < 0 || pid > UINT32_MAX || name.size() > 64 || localPort < 0 || localPort > 65535 ||
            remotePort < 0 || remotePort > 65535 || duration < 0 || duration > 5000000000LL ||
            (!tcp && duration != 0) || !localAddress.setAddress(local) || !remoteAddress.setAddress(remote)) {
            activityFailed(tr("The activity helper returned an invalid activity record."));
            return;
        }
        auto endpoint = [](const QString &address, qint64 port) {
            if (!port) return address;
            return address.contains(QLatin1Char(':'))
                       ? QStringLiteral("[%1]:%2").arg(address).arg(port)
                       : QStringLiteral("%1:%2").arg(address).arg(port);
        };
        const bool known = pid > 0 && !name.isEmpty();
        const QStringList values{QDateTime::currentDateTime().toString(Qt::ISODate),
                                 protocol, tcp ? (direction == QLatin1String("connection")
                                                      ? tr("Brief connection") : tr("Brief attempt")) :
                                 direction == QLatin1String("sent") ? tr("Sent activity") : tr("Received activity"),
                                 known ? name : tr("Unknown"), pid ? QString::number(pid) : tr("Unknown"),
                                 endpoint(local, localPort), endpoint(remote, remotePort),
                                 tcp ? tr("%1 ms").arg(duration / 1000000.0, 0, 'f', 1) : QString()};
        QList<QStandardItem *> items;
        for (const QString &value : values)
            items << new QStandardItem(value);
        items[3]->setData(known, Qt::UserRole);
        activityModel->appendRow(items);
        if (activityModel->rowCount() > 4096) {
            activityModel->removeRow(0);
            activityHistoryTruncated = true;
        }
    }
    activityOutput.remove(0, offset);
    if (activityOutput.size() > 8192 && !activityOutput.contains('\n')) {
        activityFailed(tr("The activity helper returned an oversized record."));
        return;
    }
    if (activityOutput.contains('\n') && !activityDrainScheduled) {
        activityDrainScheduled = true;
        QTimer::singleShot(0, this, [this] {
            activityDrainScheduled = false;
            readActivity();
        });
    }
    static_cast<ActivityFilter *>(activityProxy)->updateOrder();
    updateActivityControls();
}

void MainWindow::startBandwidth()
{
    const QString interfaceName = bandwidthInterface->currentData().toString();
    if (interfaceName.isEmpty()) {
        bandwidthFailed(tr("Select a network interface."));
        return;
    }
    if (QMessageBox::question(this, tr("Start Process Bandwidth"),
            tr("Process Bandwidth will count network traffic on %1 per process, including processes "
               "of other users, using kernel eBPF counters. Packet contents are not read. Results stay "
               "in memory.\n\nContinue?")
                .arg(bandwidthInterface->currentText())) != QMessageBox::Yes) {
        const QSignalBlocker blocker(bandwidthStart);
        bandwidthStart->setChecked(false);
        return;
    }
    const QString monitorPath = QString::fromUtf8(NETACTVIEW_BANDWIDTH_PATH);
    if (!trustedFile(QStringLiteral("/usr/bin/pkexec"), true)) {
        bandwidthFailed(tr("A trusted /usr/bin/pkexec is required. Install your distribution's polkit package."));
        return;
    }
    if (!trustedSessionLauncher()) {
        bandwidthFailed(tr("The trusted DNS History session launcher is missing. Use Edit > Install or update privileged helpers."));
        return;
    }
    if (!trustedFile(monitorPath, true) ||
        !trustedFile(QString::fromUtf8(NETACTVIEW_BANDWIDTH_POLICY_PATH), false)) {
        bandwidthAvailable = false;
        bandwidthFailed(tr("The bandwidth helper or policy is missing or untrusted. "
                           "Use Edit > Install or update privileged helpers."));
        return;
    }
    bandwidthReady = false;
    bandwidthOutput.clear();
    bandwidthError.clear();
    bandwidthTracker.endSession();
    QStringList arguments{monitorPath};
    if (interfaceName == QLatin1String("*"))
        arguments << QStringLiteral("--monitor-all");
    else
        arguments << QStringLiteral("--monitor") << interfaceName;
    bandwidthStatus->setText(tr("Waiting for the privileged helper session..."));
    bandwidthMonitor->start(QStringLiteral("/usr/bin/pkexec"), arguments);
}

void MainWindow::stopBandwidth()
{
    stoppingBandwidth = true;
    bandwidthReady = false;
    bandwidthOutput.clear();
    bandwidthTracker.endSession();
    if (bandwidthMonitor->state() != QProcess::NotRunning) {
        bandwidthMonitor->closeWriteChannel();
        if (!bandwidthMonitor->waitForFinished(1000)) {
            bandwidthMonitor->kill();
            bandwidthMonitor->waitForFinished(1000);
        }
    }
    syncBandwidthModel();
    bandwidthStatus->setText(tr("Monitoring stopped."));
    stoppingBandwidth = false;
    updateBandwidthControls();
}

void MainWindow::updateBandwidthControls()
{
    const bool running = bandwidthStart->isChecked() || bandwidthMonitor->state() != QProcess::NotRunning;
    bandwidthInterface->setEnabled(!running);
    bandwidthStart->setEnabled(running ||
                               (bandwidthAvailable && !bandwidthInterface->currentData().toString().isEmpty()));
    bandwidthStart->setText(running ? tr("Stop monitoring") : tr("Start monitoring"));
}

void MainWindow::bandwidthFailed(const QString &message)
{
    qWarning().noquote() << tr("Bandwidth monitoring failed: %1").arg(message);
    {
        const QSignalBlocker blocker(bandwidthStart);
        bandwidthStart->setChecked(false);
    }
    stopBandwidth();
    bandwidthStatus->setText(tr("Monitoring stopped: %1").arg(message.left(2048)));
    QMessageBox::warning(this, tr("Bandwidth monitoring failed"), message);
}

void MainWindow::readBandwidth()
{
    if (!bandwidthStart->isChecked()) {
        bandwidthMonitor->readAllStandardOutput();
        return;
    }
    bandwidthOutput += bandwidthMonitor->readAllStandardOutput();
    if (bandwidthOutput.size() > 4 * 1024 * 1024) {
        bandwidthFailed(tr("The bandwidth helper returned too much data."));
        return;
    }
    qsizetype newline;
    QSet<QString> changed;
    while ((newline = bandwidthOutput.indexOf('\n')) >= 0) {
        const QByteArray line = bandwidthOutput.left(newline);
        bandwidthOutput.remove(0, newline + 1);
        QString error;
        const auto event = bandwidth::parseLine(line, error);
        if (!event) {
            bandwidthFailed(error);
            return;
        }
        if (event->kind == bandwidth::Event::Warning) {
            bandwidthStatus->setText(tr("Monitoring %1. Warning: %2")
                                         .arg(bandwidthInterface->currentText(), event->name));
            continue;
        }
        if (event->kind == bandwidth::Event::Ready) {
            bandwidthReady = true;
            bandwidthStatus->setText(tr("Monitoring %1. Rows appear when processes use the network.")
                                         .arg(bandwidthInterface->currentText()));
            continue;
        }
        if (!bandwidthReady) {
            bandwidthFailed(tr("The bandwidth helper sent data before it was ready."));
            return;
        }
        const QString key = bandwidthTracker.apply(*event);
        if (!key.isEmpty())
            changed.insert(key);
    }
    if (bandwidthOutput.size() > 8192) {
        bandwidthFailed(tr("The bandwidth helper returned an oversized record."));
        return;
    }
    if (!changed.isEmpty() && !bandwidthSyncTimer.isActive())
        bandwidthSyncTimer.start();
    if (bandwidthTracker.overflowed())
        bandwidthStatus->setText(tr("Monitoring %1. The process limit was reached; new processes are not shown.")
                                     .arg(bandwidthInterface->currentText()));
}

QString MainWindow::userName(quint32 uid)
{
    const auto cached = userNames.constFind(uid);
    if (cached != userNames.constEnd())
        return *cached;
    const passwd *account = getpwuid(static_cast<uid_t>(uid));
    const QString name = account && account->pw_name ? QString::fromLocal8Bit(account->pw_name).left(64)
                                                     : QString::number(uid);
    if (userNames.size() < 1024)
        userNames.insert(uid, name);
    return name;
}

namespace {
void setBandwidthCell(QStandardItem *item, const QString &text, const QVariant &sort)
{
    if (item->text() != text)
        item->setText(text);
    if (item->data(Qt::UserRole) != sort)
        item->setData(sort, Qt::UserRole);
}

void setTrafficCells(const QList<QStandardItem *> &cells, const bandwidth::Traffic &traffic, quint64 allTraffic)
{
    setBandwidthCell(cells[BandwidthSent], bandwidth::formatRate(traffic.sentRate), traffic.sentRate);
    setBandwidthCell(cells[BandwidthReceived], bandwidth::formatRate(traffic.receivedRate), traffic.receivedRate);
    setBandwidthCell(cells[BandwidthTotalSent], bandwidth::formatBytes(traffic.sent),
                     QVariant::fromValue<qulonglong>(traffic.sent));
    setBandwidthCell(cells[BandwidthTotalReceived], bandwidth::formatBytes(traffic.received),
                     QVariant::fromValue<qulonglong>(traffic.received));
    const quint64 total = traffic.sent + traffic.received;
    const double share = allTraffic ? 100.0 * static_cast<double>(total) / static_cast<double>(allTraffic) : 0;
    QStandardItem *bar = cells[BandwidthTraffic];
    setBandwidthCell(bar, QStringLiteral("%1%").arg(share, 0, 'f', share > 0 && share < 10 ? 1 : 0),
                     QVariant::fromValue<qulonglong>(total));
    bar->setData(QVariant::fromValue<qulonglong>(traffic.received), TrafficReceivedRole);
    bar->setData(QVariant::fromValue<qulonglong>(traffic.sent), TrafficSentRole);
    bar->setToolTip(QObject::tr("Received %1, sent %2")
                        .arg(bandwidth::formatBytes(traffic.received), bandwidth::formatBytes(traffic.sent)));
}

QList<QStandardItem *> rowCells(QStandardItem *first)
{
    QList<QStandardItem *> cells;
    QStandardItem *parent = first->parent();
    for (int col = 0; col < BandwidthColumnCount; ++col)
        cells << (parent ? parent->child(first->row(), col)
                         : first->model()->item(first->row(), col));
    return cells;
}

QList<QStandardItem *> newRow()
{
    QList<QStandardItem *> cells;
    for (int col = 0; col < BandwidthColumnCount; ++col)
        cells << new QStandardItem;
    return cells;
}
}

void MainWindow::syncBandwidthModel()
{
    bandwidthSyncTimer.stop();
    const QVector<bandwidth::Group> groups =
        bandwidth::groupRows(bandwidthTracker.rows(), bandwidthGroup->isChecked());
    quint64 allTraffic = 0, maximum = 0;
    for (const auto &group : groups) {
        const quint64 total = group.traffic.sent + group.traffic.received;
        allTraffic += total;
        maximum = std::max(maximum, total);
    }
    bandwidthMaximum = maximum;
    const bool running = bandwidthStart->isChecked();
    QSet<QString> present;
    for (const auto &group : groups) {
        present.insert(group.key);
        QStandardItem *first = bandwidthItems.value(group.key);
        if (!first) {
            const QList<QStandardItem *> cells = newRow();
            bandwidthModel->appendRow(cells);
            first = cells.first();
            first->setData(group.key, BandwidthKeyRole);
            bandwidthItems.insert(group.key, first);
        }
        const QList<QStandardItem *> cells = rowCells(first);
        const QString name = group.kernel ? tr("Kernel (no process)") : group.name;
        setBandwidthCell(cells[BandwidthProcess], name, name.toCaseFolded());
        first->setToolTip(group.kernel
            ? tr("Traffic of sockets that belong to no program, such as kernel network tunnels or "
                 "resets for connections no program has used.")
            : group.paths.join(QLatin1Char('\n')));
        QString pids;
        if (group.pids.size() == 1)
            pids = QString::number(group.pids.first());
        else if (group.pids.size() > 1)
            pids = tr("%n processes", nullptr, group.pids.size());
        setBandwidthCell(cells[BandwidthPid], pids, group.pids.isEmpty() ? 0 : group.pids.first());
        QStringList pidList;
        for (qint64 pid : group.pids) pidList << QString::number(pid);
        cells[BandwidthPid]->setToolTip(group.pids.size() > 1 ? pidList.join(QStringLiteral(", ")) : QString());
        const QString user = group.kernel ? QString() : userName(group.uid);
        setBandwidthCell(cells[BandwidthUser], user, user);
        const QString devices = group.devices.join(QStringLiteral(", "));
        setBandwidthCell(cells[BandwidthInterface], devices, devices);
        setTrafficCells(cells, group.traffic, allTraffic);
        const QString state = !running ? tr("Stopped") : group.active ? tr("Active") : tr("Idle");
        setBandwidthCell(cells[BandwidthState], state, state);
        const QString program = group.kernel ? QString()
            : group.paths.size() == 1 ? group.paths.first() : tr("%n programs", nullptr, group.paths.size());
        setBandwidthCell(cells[BandwidthProgram], program, program);
        cells[BandwidthProgram]->setToolTip(group.paths.size() > 1 ? group.paths.join(QLatin1Char('\n')) : QString());

        QHash<QString, QStandardItem *> children;
        for (int row = 0; row < first->rowCount(); ++row)
            children.insert(first->child(row, 0)->data(BandwidthKeyRole).toString(), first->child(row, 0));
        for (auto it = group.remotes.cbegin(); it != group.remotes.cend(); ++it) {
            QStandardItem *child = children.take(it.key());
            if (!child) {
                const QList<QStandardItem *> childCells = newRow();
                first->appendRow(childCells);
                child = childCells.first();
                child->setData(it.key(), BandwidthKeyRole);
            }
            const QList<QStandardItem *> childCells = rowCells(child);
            const bool other = it.key() == QLatin1String("other");
            const QString address = other ? tr("Other addresses") : it.key();
            setBandwidthCell(childCells[BandwidthProcess], address, other ? QStringLiteral("~") : address);
            child->setToolTip(other ? tr("Remote addresses beyond the per-row limit.")
                                    : tr("Remote address %1 (all ports)").arg(it.key()));
            setTrafficCells(childCells, *it, allTraffic);
        }
        for (QStandardItem *stale : std::as_const(children))
            first->removeRow(stale->row());
    }
    for (auto it = bandwidthItems.begin(); it != bandwidthItems.end();) {
        if (present.contains(it.key())) {
            ++it;
            continue;
        }
        bandwidthModel->removeRow((*it)->row());
        it = bandwidthItems.erase(it);
    }
    bandwidthTable->viewport()->update();
    updateConnectionTraffic();
}

void MainWindow::updateConnectionTraffic()
{
    const auto rates = bandwidthReady ? bandwidthTracker.activeRemoteRates()
                                      : QHash<qint64, QHash<QString, bandwidth::Traffic>>{};
    const QString tip = tr("Rate for this process and remote IP across all its sockets and ports, "
                           "not this socket alone. Repeated on matching rows. Based on observed IP traffic "
                           "on the selected Process Bandwidth interface, including headers and retransmissions. "
                           "Start Process Bandwidth monitoring to collect rates. A dash means no rate is "
                           "available; zero does not prove no traffic occurred.");
    auto indicator = [](const QColor &color) {
        QPixmap pixmap(12, 12);
        pixmap.fill(Qt::transparent);
        QPainter painter(&pixmap);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setPen(Qt::NoPen);
        painter.setBrush(color);
        painter.drawEllipse(2, 2, 8, 8);
        return QIcon(pixmap);
    };
    const QIcon sentIcon = indicator(QColor(200, 45, 45));
    const QIcon receivedIcon = indicator(QColor(35, 155, 80));
    const QIcon idleIcon = indicator(QColor(145, 145, 145));
    for (int row = 0; row < model->rowCount(); ++row) {
        const auto *first = model->item(row, 0);
        bool pidOk = false;
        const qint64 pid = model->item(row, 6)->text().toLongLong(&pidOk);
        QHostAddress address;
        const QString addressText = model->item(row, 4)->text();
        const auto process = rates.constFind(pid);
        const bool validAddress = address.setAddress(addressText);
        const bandwidth::Traffic *traffic = nullptr;
        if (bandwidthReady && !first->data(Qt::UserRole + 2).toBool() &&
            pidOk && process != rates.cend() && validAddress) {
            const auto remote = process->constFind(address.toString());
            if (remote != process->cend())
                traffic = &*remote;
        }
        for (int col : {12, 13}) {
            QStandardItem *item = model->item(row, col);
            const double rate = traffic ? (col == 12 ? traffic->sentRate : traffic->receivedRate) : 0;
            const QString text = traffic ? bandwidth::formatRate(rate) : QStringLiteral("-");
            if (item->text() != text)
                item->setText(text);
            const QVariant sort = traffic ? QVariant(rate) : QVariant(-1.0);
            if (item->data(Qt::UserRole) != sort)
                item->setData(sort, Qt::UserRole);
            const int state = traffic ? (rate > 0 ? 2 : 1) : 0;
            if (item->data(Qt::UserRole + 3).toInt() != state) {
                item->setIcon(state == 2 ? (col == 12 ? sentIcon : receivedIcon)
                                         : state == 1 ? idleIcon : QIcon());
                item->setData(state, Qt::UserRole + 3);
            }
            if (item->toolTip() != tip)
                item->setToolTip(tip);
        }
    }
}

void MainWindow::exportBandwidth()
{
    if (bandwidthProxy->rowCount() == 0) {
        QMessageBox::information(this, tr("Nothing to export"), tr("There are no Process Bandwidth rows to export."));
        return;
    }
    const QString name = QFileDialog::getSaveFileName(this, tr("Export Process Bandwidth"),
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
    auto write = [&](QStringList values) {
        if (csv)
            for (QString &value : values) value = csvField(value);
        out << values.join(csv ? QLatin1Char(',') : QLatin1Char('\t')) << (csv ? "\r\n" : "\n");
    };
    QStringList headers;
    for (int col = 0; col < BandwidthColumnCount; ++col)
        headers << bandwidthProxy->headerData(col, Qt::Horizontal).toString();
    headers << tr("Remote address");
    write(headers);
    for (int row = 0; row < bandwidthProxy->rowCount(); ++row) {
        const QModelIndex parent = bandwidthProxy->index(row, 0);
        QStringList values;
        for (int col = 0; col < BandwidthColumnCount; ++col)
            values << bandwidthProxy->index(row, col).data().toString();
        write(values + QStringList{QString()});
        // Remote address rows repeat the program details so each line stands alone.
        for (int child = 0; child < bandwidthProxy->rowCount(parent); ++child) {
            QStringList remote = values;
            for (int col : {BandwidthSent, BandwidthReceived, BandwidthTotalSent, BandwidthTotalReceived,
                            BandwidthTraffic})
                remote[col] = bandwidthProxy->index(child, col, parent).data().toString();
            write(remote + QStringList{bandwidthProxy->index(child, 0, parent).data().toString()});
        }
    }
    out.flush();
    if (out.status() != QTextStream::Ok || !file.commit())
        QMessageBox::critical(this, tr("Export failed"), file.errorString());
}

void MainWindow::clearBandwidthData()
{
    bandwidthTracker.clear();
    bandwidthItems.clear();
    bandwidthModel->removeRows(0, bandwidthModel->rowCount());
    bandwidthMaximum = 0;
    updateConnectionTraffic();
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

namespace {
QHeaderView *columnHeader(QAbstractItemView *view)
{
    if (auto *tableView = qobject_cast<QTableView *>(view))
        return tableView->horizontalHeader();
    return static_cast<QTreeView *>(view)->header();
}
}

void MainWindow::copySelected(QAbstractItemView *view)
{
    QModelIndexList rows = view->selectionModel()->selectedRows();
    // Selection order follows clicks; copy in the order rows are shown.
    std::sort(rows.begin(), rows.end(), [view](const QModelIndex &a, const QModelIndex &b) {
        return view->visualRect(a).top() < view->visualRect(b).top();
    });
    QHeaderView *header = columnHeader(view);
    QStringList lines;
    for (const QModelIndex &index : rows) {
        QStringList values;
        for (int visual = 0; visual < header->count(); ++visual) {
            const int col = header->logicalIndex(visual);
            if (!header->isSectionHidden(col))
                values << index.siblingAtColumn(col).data().toString();
        }
        lines << values.join(QLatin1Char('\t'));
    }
    QApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
}

void MainWindow::copyColumn(QAbstractItemView *view, int column)
{
    QStringList values;
    for (const QModelIndex &index : view->selectionModel()->selectedRows())
        values << index.siblingAtColumn(column).data().toString();
    QApplication::clipboard()->setText(values.join(QLatin1Char('\n')));
}

void MainWindow::contextMenu(QAbstractItemView *view, const QPoint &position)
{
    const QModelIndex index = view->indexAt(position);
    if (!index.isValid())
        return;
    if (!view->selectionModel()->isRowSelected(index.row(), index.parent()))
        view->selectionModel()->select(index, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    QMenu menu(this);
    menu.addAction(tr("Copy selected rows"), this, [this, view] { copySelected(view); });
    menu.addAction(tr("Copy column"), this, [this, view, column = index.column()] {
        copyColumn(view, column);
    });
    if (view == table) {
        addConnectionFilterActions(menu, index);
        const QString pid = index.siblingAtColumn(6).data().toString();
        const QString name = index.siblingAtColumn(7).data().toString();
        menu.addAction(tr("Process details..."), this, [this, pid, name] { showProcessDetails(pid, name); });
        menu.addAction(tr("Investigate connection attempts..."), this,
                       [this, pid, name] { investigateProcess(pid, name); });
    } else if (view == activityTable) {
        const QString pid = index.siblingAtColumn(4).data().toString();
        const QString name = index.siblingAtColumn(3).data().toString();
        menu.addAction(tr("Investigate connection attempts..."), this,
                       [this, pid, name] { investigateProcess(pid, name); });
    }
    const auto text = index.data().toString();
    QStringList addresses;
    if (view == dnsTable && index.column() == 6) {
        addresses = registration::answerAddresses(text);
    } else if ((view == table && (index.column() == 1 || index.column() == 4))
               || (view == bandwidthTable && index.parent().isValid() && index.column() == BandwidthProcess)) {
        const auto address = registration::publicAddress(text);
        if (!address.isNull())
            addresses << address.toString();
    }

    if (!addresses.isEmpty()) {
        menu.addSeparator();
        if (addresses.size() == 1) {
            menu.addAction(tr("WHOIS lookup..."), this, [this, address = QHostAddress(addresses.first())] {
                registration::showLookup(this, address);
            });
        } else {
            auto *lookups = menu.addMenu(tr("WHOIS lookup..."));
            for (const auto &address : addresses) {
                lookups->addAction(address, this, [this, ip = QHostAddress(address)] {
                    registration::showLookup(this, ip);
                });
            }
        }
    }
    menu.exec(view->viewport()->mapToGlobal(position));
}

void MainWindow::investigateProcess(const QString &pidText, const QString &name)
{
    bool valid = false;
    const uint pid = pidText.toUInt(&valid);
    if (!valid || pid <= 1) {
        QMessageBox::information(this, tr("Connection investigation"),
                                 tr("This row does not have a known process ID to investigate."));
        return;
    }
    QFile procStat(QStringLiteral("/proc/%1/stat").arg(pid));
    if (!procStat.open(QIODevice::ReadOnly)) {
        QMessageBox::warning(this, tr("Connection investigation unavailable"),
                             tr("Cannot verify the selected process identity."));
        return;
    }
    const QByteArray statLine = procStat.read(4096);
    const qsizetype commandEnd = statLine.lastIndexOf(')');
    const QList<QByteArray> statFields = commandEnd < 0 ? QList<QByteArray>()
                                                        : statLine.mid(commandEnd + 1).simplified().split(' ');
    if (statFields.size() <= 19 || statFields.at(19).isEmpty() ||
        statFields.at(19).size() > 32 ||
        std::any_of(statFields.at(19).cbegin(), statFields.at(19).cend(),
                    [](char c) { return c < '0' || c > '9'; })) {
        QMessageBox::warning(this, tr("Connection investigation unavailable"),
                             tr("Cannot verify the selected process identity."));
        return;
    }
    const QString startTime = QString::fromLatin1(statFields.at(19));
    if (!trustedFile(QStringLiteral("/usr/bin/pkexec"), true) ||
        !trustedSessionLauncher() ||
        !trustedFile(QString::fromUtf8(NETACTVIEW_ACTIVITY_PATH), true) ||
        !trustedFile(QString::fromUtf8(NETACTVIEW_ACTIVITY_POLICY_PATH), false)) {
        QMessageBox::warning(this, tr("Connection investigation unavailable"),
                             tr("A trusted activity helper, DNS History session launcher and policies are required. Install or update the "
                                "privileged helpers first."));
        return;
    }
    auto *dialog = new QDialog(this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(tr("Investigate %1 (PID %2)").arg(name, QString::number(pid)));
    dialog->resize(850, 520);
    auto *layout = new QVBoxLayout(dialog);
    auto *summary = new QLabel(
        tr("Tracing connect() calls from this process's existing threads for up to 60 seconds. "
           "Observed stack frames can identify code paths. A timer or event-loop frame is a correlation, "
           "not proof of the original user action or exact timer."), dialog);
    summary->setWordWrap(true);
    layout->addWidget(summary);
    auto *trigger = new QLabel(tr("Trigger assessment: waiting for a connection attempt."), dialog);
    trigger->setWordWrap(true);
    layout->addWidget(trigger);
    auto *trace = new QPlainTextEdit(dialog);
    trace->setReadOnly(true);
    trace->setMaximumBlockCount(10000);
    layout->addWidget(trace, 1);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, dialog);
    layout->addWidget(buttons);
    auto *process = new PrivilegedProcess(dialog);
    process->setObjectName(QStringLiteral("connectionInvestigationProcess"));
    const auto buffer = QSharedPointer<QByteArray>::create();
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::close);
    connect(process, &PrivilegedProcess::readyReadStandardOutput, dialog, [process, buffer, trace, trigger] {
        *buffer += process->readAllStandardOutput();
        if (buffer->size() > 3 * 1024 * 1024) {
            process->closeWriteChannel();
            trace->appendPlainText(QObject::tr("Output limit reached; investigation stopped."));
            return;
        }
        qsizetype offset = 0, newline = -1;
        while ((newline = buffer->indexOf('\n', offset)) >= 0) {
            if (newline - offset > 16384) {
                trace->appendPlainText(QObject::tr("Oversized trace record; remaining output discarded."));
                buffer->clear();
                return;
            }
            const QByteArray line = buffer->mid(offset, newline - offset);
            offset = newline + 1;
            const auto doc = QJsonDocument::fromJson(line);
            if (!doc.isObject()) {
                trace->appendPlainText(QObject::tr("Invalid response from investigation helper."));
                process->closeWriteChannel();
                continue;
            }
            const QJsonObject object = doc.object();
            const QString event = object.value(QStringLiteral("event")).toString();
            if (event == QLatin1String("trace")) {
                const QString text = object.value(QStringLiteral("text")).toString();
                trace->appendPlainText(text);
                if (text.contains(QStringLiteral("QTimer::timeout")) ||
                    text.contains(QStringLiteral("QTimerInfoList::activateTimers"))) {
                    trigger->setText(QObject::tr("Trigger assessment: a Qt timer callback appears in the stack. "
                                                 "The exact timer and what scheduled it are not identified."));
                } else if (text.contains(QStringLiteral("QCoreApplication::notifyInternal2")) ||
                           text.contains(QStringLiteral("QMetaCallEvent"))) {
                    trigger->setText(QObject::tr("Trigger assessment: Qt event or queued-callback dispatch "
                                                 "appears in the stack; the originating user action is unknown."));
                } else if (text.contains(QStringLiteral("connect("))) {
                    trigger->setText(QObject::tr("Connection attempt observed. Review the stack, if available, "
                                                 "to identify the calling component."));
                }
            } else if (event == QLatin1String("notice")) {
                trace->appendPlainText(object.value(QStringLiteral("message")).toString());
            } else if (event == QLatin1String("ready")) {
                trigger->setText(QObject::tr("Waiting for strace to report connection attempts."));
            }
        }
        if (offset)
            buffer->remove(0, offset);
    });
    connect(process, &PrivilegedProcess::readyReadStandardError, dialog, [process, trace] {
        const QString error = QString::fromLocal8Bit(process->readAllStandardError()).trimmed();
        if (!error.isEmpty())
            trace->appendPlainText(QObject::tr("Investigation error: %1").arg(error));
    });
    connect(process, &PrivilegedProcess::sessionError, dialog, [trace](const QString &message) {
        trace->appendPlainText(message);
    });
    connect(process, &PrivilegedProcess::finished, dialog, [trace, trigger](int code, QProcess::ExitStatus) {
        if (code != 0)
            trigger->setText(QObject::tr("Investigation failed. See the output below."));
        else if (trace->toPlainText().indexOf(QStringLiteral("connect(")) < 0)
            trigger->setText(QObject::tr("No connection attempts were observed during this trace."));
        trace->appendPlainText(QObject::tr("Investigation stopped. Traces are temporary and were not saved."));
    });
    connect(dialog, &QDialog::finished, process, [process] {
        if (process->state() != QProcess::NotRunning) {
            process->closeWriteChannel();
            if (!process->waitForFinished(1500)) {
                process->terminate();
                if (!process->waitForFinished(1000))
                    process->kill();
            }
        }
    });
    dialog->show();
    process->start(QStringLiteral("/usr/bin/pkexec"),
                   {QString::fromUtf8(NETACTVIEW_ACTIVITY_PATH),
                    QStringLiteral("--investigate"), QString::number(pid), startTime});
}

void MainWindow::showProcessDetails(const QString &pidText, const QString &name)
{
    bool valid = false;
    const uint pid = pidText.toUInt(&valid);
    QStringList lines{tr("Connection snapshot process: %1")
                          .arg(name.isEmpty() ? tr("Unknown") : name),
                      tr("Snapshot PID: %1").arg(valid && pid ? pidText : tr("Unknown")),
                      tr("Live /proc details are not verified as the snapshot owner. PIDs can be reused.")};
    if (valid && pid) {
        const QString path = QStringLiteral("/proc/%1/").arg(pid);
        auto startTicks = [&path]() -> QByteArray {
            QFile stat(path + QStringLiteral("stat"));
            if (!stat.open(QIODevice::ReadOnly))
                return {};
            const QByteArray data = stat.read(16384);
            const int end = data.lastIndexOf(')');
            if (end < 0)
                return {};
            const QList<QByteArray> fields = data.mid(end + 1).simplified().split(' ');
            return fields.size() > 19 ? fields[19] : QByteArray();
        };
        const QByteArray before = startTicks();
        const QFileInfo processDir(path);
        const QString executable = QFileInfo(path + QStringLiteral("exe")).symLinkTarget();
        QFile commandFile(path + QStringLiteral("cmdline"));
        QString command;
        if (commandFile.open(QIODevice::ReadOnly)) {
            QByteArray contents = commandFile.read(16384);
            contents.replace('\0', ' ');
            command = QString::fromLocal8Bit(contents).trimmed();
        }
        bool ticksOk = false;
        const qulonglong ticks = before.toULongLong(&ticksOk);
        const long ticksPerSecond = sysconf(_SC_CLK_TCK);
        qint64 bootTime = 0;
        QFile systemStat(QStringLiteral("/proc/stat"));
        if (systemStat.open(QIODevice::ReadOnly)) {
            QByteArray line;
            while (!(line = systemStat.readLine()).isEmpty()) {
                if (line.startsWith("btime ")) {
                    bootTime = line.mid(6).trimmed().toLongLong();
                    break;
                }
            }
        }
        if (before.isEmpty() || before != startTicks()) {
            lines << tr("Live process details unavailable or the PID changed while reading.");
        } else {
            const QString unknown = tr("Unknown");
            lines << tr("Executable: %1").arg(executable.isEmpty() ? unknown : executable)
                  << tr("User: %1").arg(processDir.owner().isEmpty() ? unknown : processDir.owner())
                  << tr("Command line: %1").arg(command.isEmpty() ? unknown : command)
                  << tr("Started: %1").arg(ticksOk && ticksPerSecond > 0 && bootTime > 0
                          ? QDateTime::fromSecsSinceEpoch(bootTime + ticks / ticksPerSecond).toString(Qt::ISODate)
                          : unknown);
        }
    } else {
        lines << tr("Live process details unavailable.");
    }
    processDetailsText->setPlainText(lines.join(QLatin1Char('\n')));
    processDetailsDock->show();
    processDetailsDock->raise();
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
