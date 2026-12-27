// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include "bandwidth.h"
#include "privileged_process.h"

#include <QFutureWatcher>
#include <QElapsedTimer>
#include <QHash>
#include <QMainWindow>
#include <QProcess>
#include <QTimer>
#include <QStringList>
#include <QVector>
#include <memory>

extern "C" {
#include "net.h"
}

class QLineEdit;
class QSortFilterProxyModel;
class QStandardItemModel;
class QAbstractItemView;
class QTableView;
class QTreeView;
class QTimer;
class QLabel;
class QAction;
class QComboBox;
class QTabWidget;
class QPushButton;
class QCheckBox;
class QCloseEvent;
class QMenu;
class QToolButton;
class QStandardItem;
class QDockWidget;
class QPlainTextEdit;
class QTemporaryDir;
class ThemeManager;
namespace security { class Overview; }

struct ConnectionSnapshot {
    QVector<QStringList> rows;
    QStringList inodes;
    NetReadReport report{};
    quint64 bytesReceived = 0;
    quint64 bytesSent = 0;
    bool statisticsValid = false;
    QString statisticsWarning;
};

struct NetworkStatistics {
    QString update(quint64 received, quint64 sent, qint64 now);
    bool initialized = false;
    quint64 baseReceived = 0, baseSent = 0, previousReceived = 0, previousSent = 0;
    qint64 previousTime = 0;
    double receiveRate = 0, sendRate = 0;
};

struct ProcessDetails {
    QString pid;
    QString name;
    QString command;
};

struct TrackedConnection {
    QString key;
    QString inode;
    QStringList row;
    qint64 addedAt = -1;
    qint64 closedAt = -1;
};

struct DnsAttributionCandidate {
    QString pid;
    QString process;
    quint64 timestampNs = 0;
    qint64 receivedAtMs = 0;
    bool snapshot = false;
};

class MainWindow : public QMainWindow
{
public:
    MainWindow();
    ~MainWindow() override;

protected:
    void closeEvent(QCloseEvent *event) override;

private:
    void refresh();
    void showSnapshot();
    void renderSnapshot();
    void copySelected(QAbstractItemView *view);
    void startHelper();
    void stopHelper();
    void readHelper();
    void requestHelperSnapshot();
    void helperFailed(const QString &message);
    void scheduleHostLookups();
    void updateHistory(const ConnectionSnapshot &snapshot);
    void saveData(bool ask);
    void copyColumn(QAbstractItemView *view, int column);
    void contextMenu(QAbstractItemView *view, const QPoint &position);
    void showProcessDetails(const QString &pid, const QString &name);
    void investigateProcess(const QString &pid, const QString &name);
    void addConnectionFilterActions(QMenu &menu, const QModelIndex &index);
    void updateFilter();
    void startDnsCapture();
    void stopDnsCapture();
    void installHelpers();
    void readDnsCapture();
    void readDnsAttribution(const QJsonObject &object);
    void dnsCaptureFailed(const QString &message);
    void dnsAttributionFailed(const QString &message);
    void exportDnsData();
    void clearDnsData();
    void updateDnsFilter();
    void updateDnsControls();
    void refreshMonitorInterfaces();
    void attributeDnsRows(const QString &key);
    void pruneDnsAttributionEvents();
    void exportTable(QSortFilterProxyModel *source, const QString &title, const QString &emptyMessage,
                     QAbstractItemView *selectedView = nullptr);
    void startBandwidth();
    void stopBandwidth();
    void readBandwidth();
    void bandwidthFailed(const QString &message);
    void updateBandwidthControls();
    void syncBandwidthModel();
    void updateConnectionTraffic();
    void exportBandwidth();
    void clearBandwidthData();
    void startActivity();
    void stopActivity();
    void readActivity();
    void activityFailed(const QString &message);
    void updateActivityControls();
    QString userName(quint32 uid);

    QStandardItemModel *model;
    QSortFilterProxyModel *proxy;
    QTableView *table;
    QLineEdit *filter;
    QDockWidget *processDetailsDock;
    QPlainTextEdit *processDetailsText;
    security::Overview *securityOverview;
    QLabel *status;
    QTimer *timer;
    QTimer *helperTimeout;
    QFutureWatcher<ConnectionSnapshot> watcher;
    ConnectionSnapshot lastSnapshot;
    PrivilegedProcess *helper;
    PrivilegedProcess *dnsCapture;
    QTimer dnsAttributionExpiryTimer;
    QTabWidget *tabs;
    QStandardItemModel *dnsModel;
    QSortFilterProxyModel *dnsProxy;
    QTableView *dnsTable;
    QLineEdit *dnsFilter;
    QComboBox *dnsInterface;
    QPushButton *dnsStart;
    QCheckBox *dnsAttribution;
    QLabel *dnsStatus;
    PrivilegedProcess *bandwidthMonitor;
    QStandardItemModel *bandwidthModel;
    QSortFilterProxyModel *bandwidthProxy;
    QTreeView *bandwidthTable;
    QLineEdit *bandwidthFilter;
    QComboBox *bandwidthInterface;
    QPushButton *bandwidthStart;
    QCheckBox *bandwidthGroup;
    QTimer bandwidthSyncTimer;
    quint64 bandwidthMaximum = 0;
    QLabel *bandwidthStatus;
    bandwidth::Tracker bandwidthTracker;
    QHash<QString, QStandardItem *> bandwidthItems;
    QHash<quint32, QString> userNames;
    QByteArray bandwidthOutput;
    QString bandwidthError;
    bool bandwidthReady = false;
    bool bandwidthAvailable = false;
    bool stoppingBandwidth = false;
    PrivilegedProcess *activityMonitor;
    PrivilegedProcess *installerSession;
    std::shared_ptr<QTemporaryDir> installerDirectory;
    QStandardItemModel *activityModel;
    QSortFilterProxyModel *activityProxy;
    QTableView *activityTable;
    QToolButton *activityProtocols;
    QLineEdit *activityExclusions;
    QCheckBox *activityGroupByProcess;
    QPushButton *activityStart;
    QLabel *activityStatus;
    QLabel *activityHealth;
    QByteArray activityOutput;
    QString activityError;
    QString activityFailure;
    QString activityHookWarning;
    QString activityLossWarning;
    bool activityHistoryTruncated = false;
    bool activityDrainScheduled = false;
    bool activityAvailable = false;
    bool activityReady = false;
    bool stoppingActivity = false;
    ThemeManager *theme;
    QAction *helperAction;
    QAction *dnsAction;
    QAction *autoRefreshAction;
    QAction *closedAction;
    QAction *unestablishedAction;
    QAction *colorsAction;
    QAction *caseAction;
    QAction *operatorsAction;
    QAction *portNamesAction;
    QComboBox *interval;
    QLabel *filterWarning;
    QString savePath;
    QStringList headers;
    QVector<TrackedConnection> history;
    QElapsedTimer historyClock;
    NetworkStatistics networkStatistics;
    QString statisticsText;
    bool firstSnapshot = true;
    QByteArray helperOutput;
    QHash<QString, ProcessDetails> privilegedProcesses;
    bool helperReady = false;
    bool helperPending = false;
    bool dnsReady = false;
    bool dnsCaptureAvailable = false;
    bool dnsAttributionReady = false;
    bool stoppingDnsCapture = false;
    QByteArray dnsOutput;
    QHash<QString, QVector<DnsAttributionCandidate>> dnsAttributionEvents;
    QString helperWarning;
    QString dnsCaptureError;
    QHash<QString, QString> hostnames;
    QHash<QString, int> hostnameRequests;
    int hostnameFailures = 0;
    bool hostnameLimitReached = false;
};
