// SPDX-License-Identifier: GPL-2.0-or-later
#include "security.h"
#include "registration.h"
#include "privileged_process.h"

#include <QAction>
#include <QCheckBox>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDBusConnection>
#include <QDBusInterface>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDebug>
#include <QDialog>
#include <QDialogButtonBox>
#include <QGroupBox>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QSettings>
#include <QSignalBlocker>
#include <QSortFilterProxyModel>
#include <QSpinBox>
#include <QStandardItemModel>
#include <QTableView>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>
#include <limits>

namespace security {
QString Observation::key() const
{
    const QJsonArray tuple{kind, process, protocol, address, port, knownOwner()};
    return QString::fromLatin1(QCryptographicHash::hash(
        QJsonDocument(tuple).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
}

bool Baseline::contains(const Observation &observation) const
{
    return observation.knownOwner() && known.contains(observation.key());
}

bool Baseline::remember(const Observation &observation)
{
    if (!observation.knownOwner()) return false;
    const QString key = observation.key();
    if (known.contains(key)) return true;
    if (known.size() >= maximumEntries) return false;
    known.insert(key);
    return true;
}

void Baseline::advance(qint64 milliseconds)
{
    if (milliseconds > 0)
        learningMs += std::min(milliseconds, learningDuration - learningMs);
}

bool Baseline::load(QSettings &settings)
{
    const QStringList entries = settings.value(QStringLiteral("security/known")).toStringList();
    bool valid = entries.size() <= maximumEntries;
    if (valid) {
        for (const QString &key : entries) {
            if (key.size() != 64 || std::any_of(key.begin(), key.end(), [](QChar ch) {
                    return !(ch >= QLatin1Char('0') && ch <= QLatin1Char('9')) &&
                           !(ch >= QLatin1Char('a') && ch <= QLatin1Char('f'));
                })) {
                valid = false;
                break;
            }
        }
    }
    bool timeOk = false;
    const qint64 time = settings.value(QStringLiteral("security/learningMs"), 0).toLongLong(&timeOk);
    if (!valid || !timeOk || time < 0 || time > learningDuration) return false;
    known = QSet<QString>(entries.begin(), entries.end());
    learningMs = time;
    listenersSeeded = settings.value(QStringLiteral("security/listenersSeeded"), false).toBool();
    return true;
}

void Baseline::save(QSettings &settings) const
{
    settings.setValue(QStringLiteral("security/known"), QStringList(known.begin(), known.end()));
    settings.setValue(QStringLiteral("security/learningMs"), learningMs);
    settings.setValue(QStringLiteral("security/listenersSeeded"), listenersSeeded);
}

Overview::Overview(std::function<bool()> trusted, QWidget *parent)
    : QWidget(parent), trustedHelper(std::move(trusted)), monitor(new PrivilegedProcess(this)),
      startButton(new QPushButton(tr("Start security monitoring"), this)),
      listenerButton(new QPushButton(this)), outboundButton(new QPushButton(this)),
      health(new QLabel(this)), model(new QStandardItemModel(this)),
      proxy(new QSortFilterProxyModel(this)), table(new QTableView(this)), timer(new QTimer(this))
{
    setObjectName(QStringLiteral("securityOverview"));
    monitor->setObjectName(QStringLiteral("securityMonitor"));
    startButton->setObjectName(QStringLiteral("securityStart"));
    startButton->setCheckable(true);
    health->setObjectName(QStringLiteral("securityHealth"));
    health->setWordWrap(true);
    health->setTextFormat(Qt::PlainText);
    listenerButton->setObjectName(QStringLiteral("securityListeners"));
    outboundButton->setObjectName(QStringLiteral("securityOutbound"));
    table->setObjectName(QStringLiteral("securityAlerts"));
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    auto *group = new QGroupBox(tr("Security overview"), this);
    layout->addWidget(group);
    auto *groupLayout = new QVBoxLayout(group);
    auto *controls = new QHBoxLayout;
    auto *all = new QPushButton(tr("All alerts"), group);
    auto *settings = new QPushButton(tr("Settings..."), group);
    settings->setObjectName(QStringLiteral("securitySettings"));
    controls->addWidget(startButton);
    controls->addWidget(listenerButton);
    controls->addWidget(outboundButton);
    controls->addWidget(all);
    controls->addWidget(settings);
    groupLayout->addLayout(controls);
    groupLayout->addWidget(health);
    model->setHorizontalHeaderLabels({tr("Received at"), tr("Kind"), tr("Process"), tr("PID"),
                                      tr("Protocol"), tr("Address"), tr("Port"), tr("Observation")});
    proxy->setSourceModel(model);
    proxy->setFilterKeyColumn(1);
    table->setModel(proxy);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->horizontalHeader()->setStretchLastSection(true);
    table->setMaximumHeight(150);
    table->setContextMenuPolicy(Qt::CustomContextMenu);
    groupLayout->addWidget(table);
    connect(table, &QWidget::customContextMenuRequested, this, [this](const QPoint &point) {
        const QModelIndex index = table->indexAt(point);
        if (!index.isValid()) return;
        if (!table->selectionModel()->isRowSelected(index.row(), {}))
            table->selectionModel()->select(index, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
        QMenu menu(this);
        auto *known = menu.addAction(tr("Mark selected as known"), this, [this] { markKnown(); });
        const QModelIndexList selected = table->selectionModel()->selectedRows();
        known->setEnabled(std::all_of(selected.cbegin(), selected.cend(),
                                     [](const QModelIndex &row) { return row.data(Qt::UserRole + 1).toBool(); }));
        menu.exec(table->viewport()->mapToGlobal(point));
    });
    connect(startButton, &QPushButton::toggled, this, [this](bool enabled) {
        if (enabled) start(); else stop();
    });
    connect(listenerButton, &QPushButton::clicked, this, [this] { setFilter(tr("Listener")); });
    connect(outboundButton, &QPushButton::clicked, this, [this] { setFilter(tr("Outbound")); });
    connect(all, &QPushButton::clicked, this, [this] { setFilter({}); });
    connect(settings, &QPushButton::clicked, this, [this] { settingsDialog(); });
    connect(monitor, &PrivilegedProcess::readyReadStandardOutput, this, [this] { read(); });
    connect(monitor, &PrivilegedProcess::readyReadStandardError, this, [this] {
        const QString text = QString::fromLocal8Bit(monitor->readAllStandardError()).trimmed();
        if (!text.isEmpty()) helperError = text.right(2048);
    });
    connect(monitor, &PrivilegedProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (!stopping && startButton->isChecked() && error != QProcess::Crashed)
            fail(tr("Security monitor error: %1").arg(monitor->errorString()));
    });
    connect(monitor, qOverload<int, QProcess::ExitStatus>(&PrivilegedProcess::finished), this,
            [this](int, QProcess::ExitStatus) {
        if (!stopping && startButton->isChecked())
            fail(helperError.isEmpty() ? tr("Security monitoring stopped unexpectedly.") : helperError);
    });
    clock.start();
    timer->setInterval(1000);
    connect(timer, &QTimer::timeout, this, [this] { tick(); });
    timer->start();
    QSettings prefs;
    persistent = prefs.value(QStringLiteral("security/persistent"), true).toBool();
    notifications = prefs.value(QStringLiteral("security/notifications"), false).toBool();
    retentionHours = std::clamp(prefs.value(QStringLiteral("security/retentionHours"), 24).toInt(), 1, 168);
    if (persistent && !baseline.load(prefs))
        storageWarning = tr("Invalid stored baseline. Reset it in Settings before learning.");
    if (prefs.status() != QSettings::NoError)
        storageWarning = tr("Could not read security settings.");
    update();
}

Overview::~Overview() { stop(); }

bool Overview::monitoring() const
{
    return ready && startButton->isChecked();
}

void Overview::start()
{
    if (QMessageBox::question(this, tr("Start security monitoring"),
            tr("Observe TCP outbound attempts and successful UDP sends in this network namespace, "
               "including other users? TCP listeners are checked in periodic snapshots. No packet "
               "contents are read. The first five minutes of healthy capture learn known destinations. "
               "Existing listeners seed the initial baseline. Process names are not trusted identities. "
               "The baseline is stored locally if enabled in Settings. Continue?")) != QMessageBox::Yes) {
        const QSignalBlocker blocker(startButton);
        startButton->setChecked(false);
        return;
    }
    if (!trustedHelper()) {
        fail(tr("A trusted activity helper, DNS History session launcher, policies and pkexec are required. "
                "Use Edit > Install or update privileged helpers."));
        return;
    }
    ready = false;
    failure.clear();
    captureWarning.clear();
    helperError.clear();
    output.clear();
    previousTick = clock.elapsed();
    monitor->start(QStringLiteral("/usr/bin/pkexec"),
                   {QString::fromUtf8(NETACTVIEW_ACTIVITY_PATH), QStringLiteral("--monitor-security")});
    update();
}

void Overview::stop()
{
    stopping = true;
    if (monitor->state() != QProcess::NotRunning) {
        monitor->closeWriteChannel();
        if (!monitor->waitForFinished(1000)) {
            monitor->kill();
            monitor->waitForFinished(1000);
            captureWarning = tr("Security monitor did not stop cleanly; observations may be missing.");
        }
        read();
        if (!output.isEmpty())
            captureWarning = tr("Buffered security events were not processed.");
    }
    ready = false;
    output.clear();
    {
        const QSignalBlocker blocker(startButton);
        startButton->setChecked(false);
    }
    pendingNotifications = 0;
    stopping = false;
    persist();
    update();
}

void Overview::fail(const QString &message)
{
    qWarning().noquote() << message;
    failure = message.left(2048);
    if (stopping) {
        output.clear();
        ready = false;
        update();
        return;
    }
    stop();
}

void Overview::read()
{
    output += monitor->readAllStandardOutput();
    if (output.size() > 4 * 1024 * 1024) {
        output.clear();
        fail(tr("Security monitor output exceeded the buffer limit."));
        return;
    }
    int processed = 0;
    while (processed++ < 256) {
        const qsizetype newline = output.indexOf('\n');
        if (newline < 0) break;
        const QByteArray line = output.left(newline);
        output.remove(0, newline + 1);
        if (line.size() > 8192) {
            fail(tr("Oversized security event."));
            return;
        }
        QJsonParseError error;
        const QJsonDocument document = QJsonDocument::fromJson(line, &error);
        if (error.error != QJsonParseError::NoError || !document.isObject()) {
            fail(tr("Invalid security event JSON."));
            return;
        }
        const QJsonObject event = document.object();
        const QString kind = event.value(QStringLiteral("event")).toString();
        if (kind == QLatin1String("ready") && !ready) {
            ready = true;
            previousTick = clock.elapsed();
            continue;
        }
        if (!ready) {
            fail(tr("Security event received before readiness."));
            return;
        }
        if (kind == QLatin1String("warning")) {
            const QString message = event.value(QStringLiteral("message")).toString();
            if (message.isEmpty() || message.size() > 1024) {
                fail(tr("Invalid security hook warning."));
                return;
            }
            captureWarning = tr("Unavailable hooks: %1. Learning paused until restart.").arg(message);
        } else if (kind == QLatin1String("loss")) {
            const qint64 kernel = event.value(QStringLiteral("kernel")).toInteger(-1);
            const qint64 pending = event.value(QStringLiteral("pending")).toInteger(-1);
            if (kernel < 0 || pending < 0) {
                fail(tr("Invalid security loss counters."));
                return;
            }
            captureWarning = tr("Lost events: %1 kernel, %2 pending. Learning paused until restart.")
                                 .arg(kernel).arg(pending);
        } else if (kind == QLatin1String("outbound")) {
            const QString protocol = event.value(QStringLiteral("protocol")).toString();
            const QString name = event.value(QStringLiteral("process")).toString();
            const qint64 pid = event.value(QStringLiteral("pid")).toInteger(-1);
            const qint64 port = event.value(QStringLiteral("remotePort")).toInteger(-1);
            const qint64 localPort = event.value(QStringLiteral("localPort")).toInteger(-1);
            QHostAddress local, remote;
            if ((protocol != QLatin1String("TCP") && protocol != QLatin1String("UDP")) ||
                name.size() > 64 || pid < 0 || pid > std::numeric_limits<quint32>::max() ||
                port < 0 || port > 65535 || localPort < 0 || localPort > 65535 ||
                !local.setAddress(event.value(QStringLiteral("local")).toString()) ||
                !remote.setAddress(event.value(QStringLiteral("remote")).toString())) {
                fail(tr("Invalid outbound security observation."));
                return;
            }
            const QHostAddress publicPeer = registration::publicAddress(remote.toString());
            if (!publicPeer.isNull())
                observe({QStringLiteral("outbound"), name, protocol, publicPeer.toString(),
                         static_cast<int>(port), static_cast<quint32>(pid)});
        } else {
            fail(tr("Unsupported security event."));
            return;
        }
    }
    if (output.size() > 8192 && !output.contains('\n')) {
        fail(tr("Oversized partial security event."));
        return;
    }
    if (output.contains('\n') && !drainScheduled) {
        drainScheduled = true;
        QTimer::singleShot(0, this, [this] { drainScheduled = false; read(); });
    }
    update();
}

void Overview::observeListeners(const QList<QStringList> &rows, bool complete)
{
    if (!monitoring()) return;
    listenerWarning = complete ? QString() : tr("Listener snapshot incomplete; listeners may be missing.");
    if (!complete) { update(); return; }
    const bool seed = !baseline.listenersSeeded;
    for (const QStringList &row : rows) {
        if (row.size() < 9 || row[3] != QLatin1String("LISTEN")) continue;
        bool portOk = false, pidOk = false;
        const int port = row[2].toInt(&portOk);
        const quint32 pid = row[6].toUInt(&pidOk);
        QHostAddress address(row[1]);
        if (!portOk || port <= 0 || port > 65535 || address.isNull()) continue;
        const QString name = QString::fromUtf8(row[7].toUtf8().left(15));
        observe({QStringLiteral("listener"), name, row[0], address.toString(), port,
                 pidOk ? pid : 0}, seed);
    }
    if (seed && captureWarning.isEmpty() && storageWarning.isEmpty()) {
        baseline.listenersSeeded = true;
        persist();
    }
    update();
}

void Overview::observe(const Observation &observation, bool seed)
{
    if (baseline.contains(observation)) return;
    const bool learning = observation.kind == QLatin1String("outbound") && baseline.learning();
    if ((seed || learning) && observation.knownOwner()) {
        if (!captureWarning.isEmpty() || !storageWarning.isEmpty()) return;
        if (!baseline.remember(observation)) {
            storageWarning = tr("Baseline full (8192 entries). Learning paused; reset it in Settings.");
            return;
        }
        return;
    }
    const QString key = observation.key();
    if (recentlyAlerted.contains(key)) return;
    if (recentlyAlerted.size() >= 4096) {
        captureWarning = tr("Alert deduplication limit reached; additional observations are omitted.");
        return;
    }
    recentlyAlerted.insert(key, QDateTime::currentMSecsSinceEpoch());
    const bool listener = observation.kind == QLatin1String("listener");
    const QString reason = !observation.knownOwner() ? tr("Unknown owner; cannot mark as known")
        : listener ? (observation.address == QLatin1String("0.0.0.0") || observation.address == QLatin1String("::")
                          ? tr("New listener on all interfaces; firewall exposure not checked")
                          : tr("New listener; firewall exposure not checked"))
                   : tr("First-seen public destination; not evidence of a threat");
    const QStringList values{QDateTime::currentDateTime().toString(Qt::ISODate),
        listener ? tr("Listener") : tr("Outbound"),
        observation.knownOwner() ? observation.process : tr("Unknown"),
        observation.pid ? QString::number(observation.pid) : tr("Unknown"),
        observation.protocol, observation.address, QString::number(observation.port), reason};
    QList<QStandardItem *> items;
    for (const QString &value : values) items << new QStandardItem(value);
    items[0]->setData(key, Qt::UserRole);
    items[0]->setData(observation.knownOwner(), Qt::UserRole + 1);
    items[0]->setData(QDateTime::currentMSecsSinceEpoch(), Qt::UserRole + 2);
    model->insertRow(0, items);
    if (model->rowCount() > 1024) model->removeRow(model->rowCount() - 1);
    if (!baseline.learning() && notifications) ++pendingNotifications;
}

void Overview::tick()
{
    const qint64 now = clock.elapsed();
    const bool learning = baseline.learning();
    if (ready && startButton->isChecked() && captureWarning.isEmpty() && storageWarning.isEmpty())
        baseline.advance(now - previousTick);
    previousTick = now;
    const qint64 cutoff = QDateTime::currentMSecsSinceEpoch() - retentionHours * 3600000LL;
    for (int row = model->rowCount() - 1; row >= 0; --row)
        if (model->index(row, 0).data(Qt::UserRole + 2).toLongLong() < cutoff)
            model->removeRow(row);
    for (auto it = recentlyAlerted.begin(); it != recentlyAlerted.end();)
        if (it.value() < cutoff) it = recentlyAlerted.erase(it); else ++it;
    if (startButton->isChecked() &&
        (learning != baseline.learning() || now / 30000 != (now - 1000) / 30000)) persist();
    notify();
    update();
}

void Overview::persist()
{
    QSettings prefs;
    prefs.setValue(QStringLiteral("security/persistent"), persistent);
    prefs.setValue(QStringLiteral("security/notifications"), notifications);
    prefs.setValue(QStringLiteral("security/retentionHours"), retentionHours);
    if (persistent && storageWarning.isEmpty()) baseline.save(prefs);
    else if (!persistent) {
        prefs.remove(QStringLiteral("security/known"));
        prefs.remove(QStringLiteral("security/learningMs"));
        prefs.remove(QStringLiteral("security/listenersSeeded"));
    }
    prefs.sync();
    if (prefs.status() != QSettings::NoError) {
        storageWarning = tr("Could not save security settings or baseline.");
        qWarning().noquote() << storageWarning;
    }
}

void Overview::markKnown()
{
    const QModelIndexList selected = table->selectionModel()->selectedRows();
    QList<int> rows;
    for (const QModelIndex &row : selected) {
        if (!row.data(Qt::UserRole + 1).toBool()) continue;
        const QString key = row.data(Qt::UserRole).toString();
        if (!baseline.known.contains(key) && baseline.known.size() >= Baseline::maximumEntries) {
            storageWarning = tr("Baseline full. Reset it in Settings.");
            break;
        }
        baseline.known.insert(key);
        rows << proxy->mapToSource(row).row();
    }
    std::sort(rows.begin(), rows.end(), std::greater<int>());
    for (int row : rows) model->removeRow(row);
    persist();
    update();
}

void Overview::notify()
{
    if (!notifications || !pendingNotifications || notificationPending ||
        !ready || baseline.learning() || clock.elapsed() - lastNotification < 60000) return;
    const int count = pendingNotifications;
    pendingNotifications = 0;
    lastNotification = clock.elapsed();
    QDBusInterface service(QStringLiteral("org.freedesktop.Notifications"),
        QStringLiteral("/org/freedesktop/Notifications"), QStringLiteral("org.freedesktop.Notifications"),
        QDBusConnection::sessionBus());
    notificationPending = true;
    auto *watcher = new QDBusPendingCallWatcher(service.asyncCall(QStringLiteral("Notify"),
        tr("Net Activity Viewer"), uint(0), QStringLiteral("netactview-qt"),
        tr("Unusual network observations"), tr("%1 new observations. Open Security overview to investigate.")
            .arg(count), QStringList(), QVariantMap(), 10000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher] {
        const QDBusPendingReply<uint> reply = *watcher;
        notificationPending = false;
        if (reply.isError()) {
            notifications = false;
            notificationWarning = tr("Desktop notifications unavailable: %1").arg(reply.error().message());
            qWarning().noquote() << notificationWarning;
            persist();
        }
        watcher->deleteLater();
        update();
    });
}

void Overview::setFilter(const QString &kind)
{
    proxy->setFilterFixedString(kind);
    table->setVisible(true);
}

void Overview::update()
{
    int listeners = 0, outbound = 0;
    for (int row = 0; row < model->rowCount(); ++row)
        if (model->index(row, 1).data().toString() == tr("Listener")) ++listeners; else ++outbound;
    listenerButton->setText(tr("Listeners: %1").arg(listeners));
    outboundButton->setText(tr("Outbound: %1").arg(outbound));
    startButton->setText(startButton->isChecked() ? tr("Stop security monitoring") : tr("Start security monitoring"));
    QString text = !startButton->isChecked() ? tr("Stopped; monitoring does not start automatically.")
        : !ready ? tr("Waiting for authorization.")
        : baseline.learning() ? tr("Learning: %1 seconds remaining.").arg((Baseline::learningDuration - baseline.learningMs + 999) / 1000)
                              : tr("Monitoring first-seen public destinations and TCP listeners.");
    text += tr(" %1 known entries. Names are not trusted identities; no traffic is blocked.").arg(baseline.known.size());
    for (const QString &warning : {failure, captureWarning, listenerWarning, storageWarning, notificationWarning})
        if (!warning.isEmpty()) text += QLatin1Char(' ') + warning;
    health->setText(text);
    table->setVisible(model->rowCount() > 0);
}

void Overview::settingsDialog()
{
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Security settings"));
    auto *layout = new QVBoxLayout(&dialog);
    auto *description = new QLabel(tr("The baseline stores hashed process-name/protocol/endpoint tuples locally "
        "(maximum 8192). Names can be spoofed; known does not mean safe. Alerts stay in memory "
        "(maximum 1024). Learning requires five minutes of healthy outbound capture. "
        "Listener snapshots can miss short-lived sockets; encrypted DNS and other network namespaces "
        "are not inspected."), &dialog);
    description->setWordWrap(true);
    layout->addWidget(description);
    auto *save = new QCheckBox(tr("Persist baseline between sessions"), &dialog);
    save->setObjectName(QStringLiteral("securityPersistent"));
    save->setChecked(persistent);
    auto *notifyBox = new QCheckBox(tr("Desktop notifications (at most one per minute; no endpoint details)"), &dialog);
    notifyBox->setObjectName(QStringLiteral("securityNotifications"));
    notifyBox->setChecked(notifications);
    auto *retention = new QSpinBox(&dialog);
    retention->setObjectName(QStringLiteral("securityRetention"));
    retention->setRange(1, 168);
    retention->setValue(retentionHours);
    retention->setSuffix(tr(" hours alert retention"));
    layout->addWidget(save);
    layout->addWidget(notifyBox);
    layout->addWidget(retention);
    auto *reset = new QPushButton(tr("Reset baseline and restart learning"), &dialog);
    reset->setObjectName(QStringLiteral("securityReset"));
    layout->addWidget(reset);
    connect(reset, &QPushButton::clicked, &dialog, [this, &dialog] {
        if (QMessageBox::question(&dialog, tr("Reset baseline"),
            tr("Forget all known entries and alerts? The next complete listener snapshot seeds existing "
               "listeners and five minutes of healthy outbound capture learn destinations again.")) != QMessageBox::Yes) return;
        baseline = {};
        storageWarning.clear();
        recentlyAlerted.clear();
        model->removeRows(0, model->rowCount());
        pendingNotifications = 0;
        previousTick = clock.elapsed();
        persist();
        update();
    });
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted) return;
    persistent = save->isChecked();
    notifications = notifyBox->isChecked();
    if (!notifications) pendingNotifications = 0;
    retentionHours = retention->value();
    notificationWarning.clear();
    persist();
    update();
}
}
