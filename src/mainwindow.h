// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <QFutureWatcher>
#include <QElapsedTimer>
#include <QHash>
#include <QMainWindow>
#include <QProcess>
#include <QTimer>
#include <QStringList>
#include <QVector>

extern "C" {
#include "net.h"
}

class QLineEdit;
class QSortFilterProxyModel;
class QStandardItemModel;
class QTableView;
class QTimer;
class QLabel;
class QAction;
class QComboBox;
class QTabWidget;
class QPushButton;
class QCheckBox;
class QCloseEvent;
class QMenu;
class ThemeManager;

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
    void copySelected(QTableView *view);
    void startHelper();
    void installHelper();
    void stopHelper();
    void readHelper();
    void requestHelperSnapshot();
    void helperFailed(const QString &message);
    void scheduleHostLookups();
    void updateHistory(const ConnectionSnapshot &snapshot);
    void saveData(bool ask);
    void copyColumn(QTableView *view, int column);
    void contextMenu(QTableView *view, const QPoint &position);
    void addConnectionFilterActions(QMenu &menu, const QModelIndex &index);
    void updateFilter();
    void startDnsCapture();
    void startDnsAttribution();
    void launchDnsCapture();
    void stopDnsCapture();
    void installDnsCapture();
    void installDnsAttribution();
    void readDnsCapture();
    void readDnsAttribution();
    void dnsCaptureFailed(const QString &message);
    void dnsAttributionFailed(const QString &message);
    void exportDnsData();
    void clearDnsData();
    void updateDnsFilter();
    void updateDnsControls();
    void attributeDnsRows(const QString &key);
    void pruneDnsAttributionEvents();
    void stopDnsAttribution();

    QStandardItemModel *model;
    QSortFilterProxyModel *proxy;
    QTableView *table;
    QLineEdit *filter;
    QLabel *status;
    QTimer *timer;
    QTimer *helperTimeout;
    QFutureWatcher<ConnectionSnapshot> watcher;
    ConnectionSnapshot lastSnapshot;
    QProcess *helper;
    QProcess *dnsCapture;
    QProcess *dnsAttributionProcess;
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
    bool dnsAttributionAvailable = false;
    bool dnsAttributionReady = false;
    bool dnsCaptureLaunched = false;
    bool stoppingDnsCapture = false;
    QByteArray dnsOutput;
    QByteArray dnsAttributionOutput;
    QHash<QString, QVector<DnsAttributionCandidate>> dnsAttributionEvents;
    QString helperWarning;
    QString dnsAttributionWarning;
    QHash<QString, QString> hostnames;
    QHash<QString, int> hostnameRequests;
    int hostnameFailures = 0;
    bool hostnameLimitReached = false;
};
