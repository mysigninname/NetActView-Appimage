// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <QElapsedTimer>
#include <QHash>
#include <QSet>
#include <QStringList>
#include <QWidget>
#include <functional>

class QLabel;
class QPushButton;
class QProcess;
class QStandardItemModel;
class QSortFilterProxyModel;
class QTableView;
class QTimer;
class PrivilegedProcess;
class QSettings;

namespace security {
struct Observation {
    QString kind;
    QString process;
    QString protocol;
    QString address;
    int port = 0;
    quint32 pid = 0;
    bool knownOwner() const { return pid && !process.isEmpty(); }
    QString key() const;
};

class Baseline {
public:
    static constexpr qint64 learningDuration = 300000;
    static constexpr int maximumEntries = 8192;
    QSet<QString> known;
    qint64 learningMs = 0;
    bool listenersSeeded = false;
    bool contains(const Observation &observation) const;
    bool remember(const Observation &observation);
    bool learning() const { return learningMs < learningDuration; }
    void advance(qint64 milliseconds);
    bool load(QSettings &settings);
    void save(QSettings &settings) const;
};

class Overview : public QWidget {
public:
    explicit Overview(std::function<bool()> trustedHelper, QWidget *parent = nullptr);
    ~Overview() override;
    void observeListeners(const QList<QStringList> &rows, bool complete);
    bool monitoring() const;
    void stop();

private:
    void start();
    void read();
    void fail(const QString &message);
    void observe(const Observation &observation, bool seed = false);
    void update();
    void tick();
    void settingsDialog();
    void persist();
    void markKnown();
    void notify();
    void setFilter(const QString &kind);
    std::function<bool()> trustedHelper;
    Baseline baseline;
    PrivilegedProcess *monitor;
    QPushButton *startButton;
    QPushButton *listenerButton;
    QPushButton *outboundButton;
    QLabel *health;
    QStandardItemModel *model;
    QSortFilterProxyModel *proxy;
    QTableView *table;
    QTimer *timer;
    QElapsedTimer clock;
    qint64 previousTick = 0;
    qint64 lastNotification = -60000;
    QByteArray output;
    QString captureWarning;
    QString listenerWarning;
    QString storageWarning;
    QString notificationWarning;
    QString failure;
    QString helperError;
    bool ready = false;
    bool stopping = false;
    bool drainScheduled = false;
    bool persistent = true;
    bool notifications = false;
    bool notificationPending = false;
    int retentionHours = 24;
    int pendingNotifications = 0;
    QHash<QString, qint64> recentlyAlerted;
};
}
