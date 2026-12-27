// SPDX-License-Identifier: GPL-2.0-or-later
#include "mainwindow.h"
#include "csv.h"
#include "installer.h"
#include "registration.h"
#include "security.h"
#include "theme.h"
#include "privileged_process.h"

#include <QAbstractItemModel>
#include <QAbstractButton>
#include <QAction>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QDockWidget>
#include <QLineEdit>
#include <QListWidget>
#include <QHostInfo>
#include <QIcon>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QMenu>
#include <QSettings>
#include <QStandardPaths>
#include <QStandardItemModel>
#include <QTemporaryDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QDBusConnection>
#include <QDBusVariant>
#include <QTableView>
#include <QTabWidget>
#include <QTextBrowser>
#include <QTreeView>
#include <QPushButton>
#include <QPlainTextEdit>
#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QNetworkInterface>
#include <QTimer>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QtTest>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

class FakePortal : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.freedesktop.portal.Settings")
public slots:
    QDBusVariant Read(const QString &, const QString &)
    {
        return QDBusVariant(QVariant::fromValue(QDBusVariant(QVariant::fromValue(1u))));
    }
signals:
    void SettingChanged(const QString &group, const QString &key, const QDBusVariant &value);
};

class FakeNotifications : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.freedesktop.Notifications")
public:
    int calls = 0;
    QString body;
public slots:
    uint Notify(const QString &, uint, const QString &, const QString &, const QString &text,
                const QStringList &, const QVariantMap &, int)
    {
        ++calls;
        body = text;
        return 1;
    }
};

class UiTest : public QObject
{
    Q_OBJECT
private slots:
    void initTestCase()
    {
        QCoreApplication::setOrganizationName(QStringLiteral("NetactViewTests"));
        QCoreApplication::setApplicationName(QStringLiteral("QtUi"));
        QStandardPaths::setTestModeEnabled(true);
    }

    void privilegedProcessBrokerStateEndsAtNotRunning()
    {
        PrivilegedProcess process;
        process.brokerMode = true;
        process.channelState = QProcess::Starting;
        QCOMPARE(process.state(), QProcess::Starting);
        process.channelRunning = true;
        process.channelState = QProcess::Running;
        QCOMPARE(process.state(), QProcess::Running);
        process.acceptExit(0);
        QCOMPARE(process.state(), QProcess::NotRunning);
    }

    void init()
    {
        QSettings settings;
        settings.clear();
        settings.sync();
    }

    void registrationLookupTargets()
    {
        QCOMPARE(registration::answerAddresses(
                     QStringLiteral("CNAME: example.org, A: 192.168.1.2, A: 20.26.156.210, "
                                    "AAAA: 2606:4700::1111, A: 20.26.156.210 (truncated)")),
                 (QStringList{QStringLiteral("20.26.156.210"), QStringLiteral("2606:4700::1111")}));
        for (const auto *address : {"::ffff:10.0.0.1", "100.64.0.1", "fe80::1%eth0", "224.1.1.1", "2001:db8::1"})
            QVERIFY(registration::publicAddress(QLatin1String(address)).isNull());

        const auto bootstrap = QJsonDocument::fromJson(
            "{\"services\":["
            "[[\"20.26.0.0/16\"],[\"http://example.org/\",\"https://example.org/registry/\"]],"
            "[[\"20.0.0.0/8\"],[\"https://example.net/\"]],"
            "[[\"2606::/16\"],[\"https://example.com/rdap\"]]]}").object();
        QCOMPARE(registration::registryUrl(bootstrap, QHostAddress(QStringLiteral("20.26.156.210"))),
                 QUrl(QStringLiteral("https://example.org/registry/ip/20.26.156.210")));
        QCOMPARE(registration::registryUrl(bootstrap, QHostAddress(QStringLiteral("2606:4700::1111"))),
                 QUrl(QStringLiteral("https://example.com/rdap/ip/2606:4700::1111")));
        QVERIFY(registration::registryUrl(bootstrap, QHostAddress(QStringLiteral("8.8.8.8"))).isEmpty());
    }

    void registrationShowsNestedAbuseContactAndNotices()
    {
        const auto record = QJsonDocument::fromJson(
            "{\"name\":\"NET-EXAMPLE\",\"startAddress\":\"20.0.0.0\",\"endAddress\":\"20.31.255.255\","
            "\"cidr0_cidrs\":[{\"v4prefix\":\"20.0.0.0\",\"length\":11}],"
            "\"entities\":[{\"roles\":[\"registrant\"],\"vcardArray\":[\"vcard\",[[\"fn\",{},\"text\",\"Example Corp\"]]],"
            "\"entities\":[{\"roles\":[\"abuse\"],\"vcardArray\":[\"vcard\",[[\"email\",{},\"text\",\"abuse@example.org\"]]]}]}],"
            "\"notices\":[{\"title\":\"Terms\",\"description\":[\"Registry terms apply.\"]}]}").object();
        const auto summary = registration::registrationText(record, false);
        QVERIFY(summary.contains(QStringLiteral("Registered to: Example Corp")));
        QVERIFY(summary.contains(QStringLiteral("20.0.0.0/11")));
        QVERIFY(summary.contains(QStringLiteral("abuse@example.org")));
        QVERIFY(!summary.contains(QStringLiteral("Registry terms apply.")));
        QVERIFY(registration::registrationText(record, true).contains(QStringLiteral("Registry terms apply.")));
    }

    void dnsPeepTabAndControlsExist()
    {
        MainWindow window;
        window.show();
        auto *tabs = window.findChild<QTabWidget *>();
        auto *table = window.findChild<QTableView *>(QStringLiteral("dnsPeepTable"));
        auto *filter = window.findChild<QLineEdit *>(QStringLiteral("dnsPeepFilter"));
        auto *interface = window.findChild<QComboBox *>(QStringLiteral("dnsPeepInterface"));
        auto *installHelpers = window.findChild<QAction *>(QStringLiteral("installPrivilegedHelper"));
        auto *start = window.findChild<QPushButton *>(QStringLiteral("dnsPeepStart"));
        auto *attribution = window.findChild<QCheckBox *>(QStringLiteral("dnsPeepAttribution"));
        auto *clear = window.findChild<QPushButton *>(QStringLiteral("dnsPeepClear"));
        auto *exportButton = window.findChild<QPushButton *>(QStringLiteral("dnsPeepExport"));
        auto *status = window.findChild<QLabel *>(QStringLiteral("dnsPeepStatus"));
        QVERIFY(tabs && table && filter && interface && installHelpers && start && attribution && clear &&
                exportButton && status);
        QVERIFY(!window.findChild<QPushButton *>(QStringLiteral("dnsHistorySetup")));
        QCOMPARE(tabs->count(), 3);
        QCOMPARE(tabs->tabText(1), QStringLiteral("DNS History"));
        QVERIFY(table->isSortingEnabled());
        QCOMPARE(table->model()->columnCount(), 9);
        QCOMPARE(table->model()->headerData(7, Qt::Horizontal).toString(), QStringLiteral("Process"));
        QCOMPARE(table->model()->headerData(8, Qt::Horizontal).toString(), QStringLiteral("PID"));
        QCOMPARE(filter->text(), QString());
        QCOMPARE(start->isChecked(), false);
        QVERIFY(status->text().contains(QStringLiteral("interface"), Qt::CaseInsensitive) ||
                status->text().contains(QStringLiteral("Capture stopped")) ||
                status->text().contains(QStringLiteral("Install or update")));
        if (interface->count() > 1) {
            QVERIFY(interface->isEnabled());
            interface->setCurrentIndex(1);
            QVERIFY(!interface->currentData().toString().isEmpty());
            QVERIFY(start->isEnabled() || status->text().contains(QStringLiteral("Install")));
        } else {
            QVERIFY(!interface->isEnabled());
        }
        for (const auto &networkInterface : QNetworkInterface::allInterfaces()) {
            if ((networkInterface.flags() & QNetworkInterface::IsUp) &&
                (networkInterface.flags() & QNetworkInterface::IsLoopBack))
                QVERIFY(interface->findData(networkInterface.name()) >= 0);
        }

        interface->setCurrentIndex(0);
        QVERIFY(!start->isEnabled());
    }

    void monitorInterfacesRefreshWithoutRestart()
    {
        MainWindow window;
        auto *interface = window.findChild<QComboBox *>(QStringLiteral("dnsPeepInterface"));
        auto *timer = window.findChild<QTimer *>(QStringLiteral("monitorInterfacesTimer"));
        auto *start = window.findChild<QPushButton *>(QStringLiteral("dnsPeepStart"));
        auto *status = window.findChild<QLabel *>(QStringLiteral("dnsPeepStatus"));
        auto *bandwidth = window.findChild<QComboBox *>(QStringLiteral("bandwidthInterface"));
        auto *bandwidthStart = window.findChild<QPushButton *>(QStringLiteral("bandwidthStart"));
        auto *bandwidthStatus = window.findChild<QLabel *>(QStringLiteral("bandwidthStatus"));
        QVERIFY(interface && timer && start && status && bandwidth && bandwidthStart && bandwidthStatus);
        QCOMPARE(bandwidth->currentData().toString(), QStringLiteral("*"));
        QString active;
        for (const auto &networkInterface : QNetworkInterface::allInterfaces()) {
            if (networkInterface.flags() & QNetworkInterface::IsUp) {
                active = networkInterface.name();
                break;
            }
        }
        QVERIFY(!active.isEmpty());
        const int activeIndex = interface->findData(active);
        QVERIFY(activeIndex > 0);
        interface->removeItem(activeIndex);
        const int bandwidthIndex = bandwidth->findData(active);
        QVERIFY(bandwidthIndex > 0);
        bandwidth->removeItem(bandwidthIndex);
        QVERIFY(interface->findData(active) < 0);
        QTRY_VERIFY_WITH_TIMEOUT(interface->findData(active) > 0, 5000);
        QVERIFY(bandwidth->findData(active) > 0);
        QCOMPARE(bandwidth->currentData().toString(), QStringLiteral("*"));
        QVERIFY(interface->isEnabled());

        interface->setCurrentIndex(interface->findData(active));
        bandwidth->setCurrentIndex(bandwidth->findData(active));
        interface->addItem(QStringLiteral("stale"), QStringLiteral("stale-test-interface"));
        bandwidth->addItem(QStringLiteral("stale"), QStringLiteral("stale-test-interface"));
        QVERIFY(QMetaObject::invokeMethod(timer, "timeout"));
        QCOMPARE(interface->currentData().toString(), active);
        QCOMPARE(bandwidth->currentData().toString(), active);
        QCOMPARE(interface->findData(QStringLiteral("stale-test-interface")), -1);
        QCOMPARE(bandwidth->findData(QStringLiteral("stale-test-interface")), -1);

        interface->addItem(QStringLiteral("removed"), QStringLiteral("removed-test-interface"));
        interface->setCurrentIndex(interface->findData(QStringLiteral("removed-test-interface")));
        {
            const QSignalBlocker blocker(start);
            start->setChecked(true);
        }
        bandwidth->addItem(QStringLiteral("stale"), QStringLiteral("stale-test-interface"));
        QVERIFY(QMetaObject::invokeMethod(timer, "timeout"));
        QCOMPARE(interface->currentData().toString(), QStringLiteral("removed-test-interface"));
        QCOMPARE(bandwidth->findData(QStringLiteral("stale-test-interface")), -1);
        {
            const QSignalBlocker blocker(start);
            start->setChecked(false);
        }
        QVERIFY(QMetaObject::invokeMethod(timer, "timeout"));
        QVERIFY(interface->currentData().toString().isEmpty());
        QVERIFY(!start->isEnabled());
        QVERIFY(status->text().contains(QStringLiteral("no longer available")));

        bandwidth->addItem(QStringLiteral("removed"), QStringLiteral("removed-test-interface"));
        bandwidth->setCurrentIndex(bandwidth->findData(QStringLiteral("removed-test-interface")));
        {
            const QSignalBlocker blocker(bandwidthStart);
            bandwidthStart->setChecked(true);
        }
        interface->addItem(QStringLiteral("stale"), QStringLiteral("stale-test-interface"));
        QVERIFY(QMetaObject::invokeMethod(timer, "timeout"));
        QCOMPARE(bandwidth->currentData().toString(), QStringLiteral("removed-test-interface"));
        QCOMPARE(interface->findData(QStringLiteral("stale-test-interface")), -1);
        {
            const QSignalBlocker blocker(bandwidthStart);
            bandwidthStart->setChecked(false);
        }
        QVERIFY(QMetaObject::invokeMethod(timer, "timeout"));
        QVERIFY(bandwidth->currentData().toString().isEmpty());
        QVERIFY(!bandwidthStart->isEnabled());
        QVERIFY(bandwidthStatus->text().contains(QStringLiteral("no longer available")));
    }

    void helperStatusWithoutAppImage()
    {
        const bool hadSharun = qEnvironmentVariableIsSet("SHARUN_DIR");
        const QByteArray sharun = qgetenv("SHARUN_DIR");
        qunsetenv("SHARUN_DIR");
        MainWindow window;
        auto *action = window.findChild<QAction *>(QStringLiteral("installPrivilegedHelper"));
        auto *menu = action ? qobject_cast<QMenu *>(action->parent()) : nullptr;
        const bool invoked = menu && QMetaObject::invokeMethod(menu, "aboutToShow");
        const QString text = action ? action->text() : QString();
        if (hadSharun)
            qputenv("SHARUN_DIR", sharun);
        QVERIFY(action);
        QVERIFY(menu);
        QVERIFY(invoked);
        QVERIFY(text.contains(QStringLiteral("status unavailable")));
    }

    void connectionsActivityFiltersAndAlerts()
    {
        MainWindow window;
        window.show();
        auto *table = window.findChild<QTableView *>(QStringLiteral("activityTable"));
        auto *tcp = window.findChild<QAction *>(QStringLiteral("activityProtocolTCP"));
        auto *udp = window.findChild<QAction *>(QStringLiteral("activityProtocolUDP"));
        auto *icmp6 = window.findChild<QAction *>(QStringLiteral("activityProtocolICMPv6"));
        auto *exclusions = window.findChild<QLineEdit *>(QStringLiteral("activityExclusions"));
        auto *group = window.findChild<QCheckBox *>(QStringLiteral("activityGroupByProcess"));
        auto *start = window.findChild<QPushButton *>(QStringLiteral("activityStart"));
        auto *clear = window.findChild<QPushButton *>(QStringLiteral("activityClear"));
        auto *status = window.findChild<QLabel *>(QStringLiteral("activityStatus"));
        auto *health = window.findChild<QLabel *>(QStringLiteral("activityHealth"));
        auto *exportVisible = window.findChild<QAction *>(QStringLiteral("activityExportVisible"));
        auto *exportSelected = window.findChild<QAction *>(QStringLiteral("activityExportSelected"));
        auto *monitor = window.findChild<QProcess *>(QStringLiteral("activityMonitor"));
        QVERIFY(table && tcp && udp && icmp6 && exclusions && group && start && clear && status && health &&
                exportVisible && exportSelected && monitor);
        QCOMPARE(health->text(), QStringLiteral("Stopped"));
        QVERIFY(!start->isChecked());
        {
            const QSignalBlocker blocker(start);
            start->setChecked(true);
        }
        monitor->start(QStringLiteral("/bin/cat"));
        QVERIFY(monitor->waitForStarted());
        const auto send = [monitor](const QByteArray &line) { monitor->write(line + '\n'); };
        send("{\"event\":\"ready\"}");
        send("{\"event\":\"activity\",\"protocol\":\"TCP\",\"pid\":42,\"process\":\"curl\","
             "\"local\":\"127.0.0.1\",\"remote\":\"127.0.0.1\",\"localPort\":1234,"
             "\"remotePort\":80,\"direction\":\"connection\",\"durationNs\":5000000000}");
        send("{\"event\":\"activity\",\"protocol\":\"ICMP\",\"pid\":43,\"process\":\"ping\","
             "\"local\":\"0.0.0.0\",\"remote\":\"127.0.0.1\",\"localPort\":0,"
             "\"remotePort\":0,\"direction\":\"sent\",\"durationNs\":0}");
        send("{\"event\":\"activity\",\"protocol\":\"ICMP\",\"pid\":0,\"process\":\"\","
             "\"local\":\"0.0.0.0\",\"remote\":\"127.0.0.1\",\"localPort\":0,"
             "\"remotePort\":0,\"direction\":\"received\",\"durationNs\":0}");
        send("{\"event\":\"activity\",\"protocol\":\"ICMP\",\"pid\":44,\"process\":\"odd,name\","
             "\"local\":\"0.0.0.0\",\"remote\":\"127.0.0.1\",\"localPort\":0,"
             "\"remotePort\":0,\"direction\":\"sent\",\"durationNs\":0}");
        QTRY_COMPARE(table->model()->rowCount(), 4);
        QVERIFY(status->text().contains(QStringLiteral("4 matching")));
        QCOMPARE(health->text(), QStringLiteral("Active"));
        QCOMPARE(table->model()->index(0, 3).data().toString(), QStringLiteral("odd,name"));
        QCOMPARE(table->model()->index(3, 7).data().toString(), QStringLiteral("5000.0 ms"));
        group->setChecked(true);
        send("{\"event\":\"activity\",\"protocol\":\"TCP\",\"pid\":42,\"process\":\"curl\","
             "\"local\":\"127.0.0.1\",\"remote\":\"127.0.0.1\",\"localPort\":1235,"
             "\"remotePort\":80,\"direction\":\"attempt\",\"durationNs\":1000000000}");
        QTRY_COMPARE(table->model()->rowCount(), 5);
        QCOMPARE(table->model()->index(0, 3).data().toString(), QStringLiteral("curl"));
        QCOMPARE(table->model()->index(0, 7).data().toString(), QStringLiteral("1000.0 ms"));
        QCOMPARE(table->model()->index(1, 7).data().toString(), QStringLiteral("5000.0 ms"));
        QCOMPARE(table->model()->index(2, 3).data().toString(), QStringLiteral("odd,name"));
        table->selectAll();
        const QModelIndex clicked = table->model()->index(0, 3);
        table->scrollTo(clicked);
        const QPoint position = table->visualRect(clicked).center();
        QCOMPARE(table->indexAt(position), clicked);
        const auto copy = [&](const QString &label) {
            bool triggered = false;
            QTimer::singleShot(0, &window, [&] {
                if (auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget())) {
                    for (auto *action : menu->actions()) {
                        if (action->text() == label) {
                            action->trigger();
                            triggered = true;
                            break;
                        }
                    }
                    menu->close();
                }
            });
            QContextMenuEvent event(QContextMenuEvent::Mouse, position, table->viewport()->mapToGlobal(position));
            QApplication::sendEvent(table->viewport(), &event);
            return triggered;
        };
        QStringList rows;
        for (int row = 0; row < table->model()->rowCount(); ++row) {
            QStringList fields;
            for (int column = 0; column < table->model()->columnCount(); ++column)
                fields << table->model()->index(row, column).data().toString();
            rows << fields.join(QLatin1Char('\t'));
        }
        QVERIFY(copy(QStringLiteral("Copy selected rows")));
        QCOMPARE(QApplication::clipboard()->text(), rows.join(QLatin1Char('\n')));
        QVERIFY(copy(QStringLiteral("Copy column")));
        QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("curl\ncurl\nodd,name\nUnknown\nping"));
        QTemporaryDir exportDir;
        QVERIFY(exportDir.isValid());
        table->selectionModel()->select(table->model()->index(0, 0),
                                        QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
        const auto exportTo = [&](QAction *action, const QString &path) {
            bool found = false;
            QTimer::singleShot(0, &window, [&] {
                if (auto *dialog = qobject_cast<QFileDialog *>(QApplication::activeModalWidget())) {
                    found = true;
                    dialog->selectFile(path);
                    QMetaObject::invokeMethod(dialog, "accept");
                }
            });
            action->trigger();
            return found;
        };
        const QString selectedPath = exportDir.filePath(QStringLiteral("selected.txt"));
        QVERIFY(exportTo(exportSelected, selectedPath));
        QFile selectedFile(selectedPath);
        QVERIFY(selectedFile.open(QIODevice::ReadOnly));
        const QList<QByteArray> selectedLines = selectedFile.readAll().trimmed().split('\n');
        QCOMPARE(selectedLines.size(), 2);
        QCOMPARE(QString::fromUtf8(selectedLines[1]), rows[0]);
        const QString visiblePath = exportDir.filePath(QStringLiteral("visible.txt"));
        QVERIFY(exportTo(exportVisible, visiblePath));
        QFile visibleFile(visiblePath);
        QVERIFY(visibleFile.open(QIODevice::ReadOnly));
        QCOMPARE(visibleFile.readAll().trimmed().split('\n').size(), 6);
        group->setChecked(false);
        QCOMPARE(table->model()->index(0, 7).data().toString(), QStringLiteral("1000.0 ms"));
        QCOMPARE(table->model()->index(1, 3).data().toString(), QStringLiteral("odd,name"));
        group->setChecked(true);
        tcp->setChecked(false);
        udp->setChecked(false);
        icmp6->setChecked(false);
        QCOMPARE(table->model()->rowCount(), 3);
        exclusions->setText(QStringLiteral("ping, curl, odd\\,name"));
        QCOMPARE(table->model()->rowCount(), 1);
        QCOMPARE(table->model()->index(0, 3).data().toString(), QStringLiteral("Unknown"));
        QVERIFY(status->text().contains(QStringLiteral("1 matching")));
        send("{\"event\":\"loss\",\"kernel\":2,\"pending\":1}");
        QTRY_VERIFY(status->text().contains(QStringLiteral("alerts may be incomplete")));
        QCOMPARE(health->text(), QStringLiteral("Warning: incomplete"));
        clear->click();
        QCOMPARE(table->model()->rowCount(), 0);
        QVERIFY(status->text().contains(QStringLiteral("alerts may be incomplete")));
        const QByteArray burst = "{\"event\":\"activity\",\"protocol\":\"ICMP\",\"pid\":0,\"process\":\"\","
                                 "\"local\":\"0.0.0.0\",\"remote\":\"127.0.0.1\",\"localPort\":0,"
                                 "\"remotePort\":0,\"direction\":\"sent\",\"durationNs\":0}";
        for (int i = 0; i < 300; ++i)
            send(burst);
        QTRY_COMPARE(table->model()->rowCount(), 300);
        clear->click();
        {
            const QSignalBlocker blocker(start);
            start->setChecked(false);
        }
        monitor->closeWriteChannel();
        QVERIFY(monitor->waitForFinished());
        window.close();
        MainWindow restored;
        QCOMPARE(restored.findChild<QLineEdit *>(QStringLiteral("activityExclusions"))->text(),
                 QStringLiteral("ping, curl, odd\\,name"));
        QVERIFY(!restored.findChild<QAction *>(QStringLiteral("activityProtocolTCP"))->isChecked());
        QVERIFY(restored.findChild<QCheckBox *>(QStringLiteral("activityGroupByProcess"))->isChecked());
        QVERIFY(restored.findChild<QAction *>(QStringLiteral("activityProtocolICMP"))->isChecked());
        QVERIFY(!restored.findChild<QPushButton *>(QStringLiteral("activityStart"))->isChecked());
    }

    void dnsHistoryHelpExplainsAttributionLimits()
    {
        MainWindow window;
        auto *action = window.findChild<QAction *>(QStringLiteral("dnsHistoryHelp"));
        QVERIFY(action);
        bool seen = false;
        QTimer::singleShot(0, &window, [&] {
            auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
            auto *content = dialog ? dialog->findChild<QTextBrowser *>(QStringLiteral("helpContent")) : nullptr;
            if (!content)
                return;
            const QString text = content->toPlainText();
            seen = text.contains(QStringLiteral("systemd-resolved")) &&
                   text.contains(QStringLiteral("TCP is matched by connection")) &&
                   text.contains(QStringLiteral("Unknown")) &&
                   text.contains(QStringLiteral("shared privileged session")) &&
                   text.contains(QStringLiteral("Encrypted DNS"));
            dialog->accept();
        });
        action->trigger();
        QVERIFY(seen);
    }

    void dnsHistoryAttributesTcpByConnectionAndRejectsAmbiguity()
    {
        MainWindow window;
        auto *start = window.findChild<QPushButton *>(QStringLiteral("dnsPeepStart"));
        auto *attribution = window.findChild<QCheckBox *>(QStringLiteral("dnsPeepAttribution"));
        auto *capture = window.findChild<QProcess *>(QStringLiteral("dnsCaptureProcess"));
        auto *table = window.findChild<QTableView *>(QStringLiteral("dnsPeepTable"));
        QVERIFY(start && attribution && capture && table);
        const auto processFor = [table](const QString &name, int column) {
            for (int row = 0; row < table->model()->rowCount(); ++row) {
                if (table->model()->index(row, 4).data().toString() == name)
                    return table->model()->index(row, column).data().toString();
            }
            return QString();
        };
        {
            const QSignalBlocker blocker(start);
            start->setChecked(true);
        }
        attribution->setChecked(true);
        capture->start(QStringLiteral("/bin/cat"));
        QVERIFY(capture->waitForStarted());
        const auto send = [capture](const QByteArray &line) { capture->write(line + '\n'); };
        send("{\"ready\":true,\"attributionReady\":true}");
        send("{\"attribution\":true,\"transport\":\"TCP\",\"client\":\"::1\",\"clientPort\":4444,"
             "\"server\":\"::1\",\"serverPort\":53,\"timestampNs\":\"1000000000\","
             "\"pid\":\"42\",\"process\":\"resolver\",\"snapshot\":true}");
        send("{\"transport\":\"TCP\",\"client\":\"::1\",\"clientPort\":4444,\"server\":\"::1\","
             "\"serverPort\":53,\"queryTimestampNs\":\"1050000000\",\"name\":\"example.com\","
             "\"type\":1,\"id\":1,\"class\":1,\"result\":\"A: 192.0.2.3\"}");
        QTRY_COMPARE(table->model()->rowCount(), 1);
        QTRY_COMPARE(processFor(QStringLiteral("example.com"), 7), QStringLiteral("resolver"));
        QCOMPARE(processFor(QStringLiteral("example.com"), 8), QStringLiteral("42"));
        send("{\"attribution\":true,\"transport\":\"TCP\",\"client\":\"::1\",\"clientPort\":4444,"
             "\"server\":\"::1\",\"serverPort\":53,\"timestampNs\":\"1040000000\","
             "\"pid\":\"43\",\"process\":\"other\"}");
        QTRY_COMPARE(processFor(QStringLiteral("example.com"), 7), QStringLiteral("Unknown"));
        QCOMPARE(processFor(QStringLiteral("example.com"), 8), QStringLiteral("Unknown"));
        send("{\"transport\":\"TCP\",\"client\":\"::1\",\"clientPort\":5555,\"server\":\"::1\","
             "\"serverPort\":53,\"queryTimestampNs\":\"2050000000\",\"name\":\"example.net\","
             "\"type\":1,\"id\":2,\"class\":1,\"result\":\"A: 192.0.2.4\"}");
        QTRY_COMPARE(table->model()->rowCount(), 2);
        QCOMPARE(processFor(QStringLiteral("example.net"), 7), QStringLiteral("Unknown"));
        send("{\"attribution\":true,\"transport\":\"TCP\",\"client\":\"::1\",\"clientPort\":5555,"
             "\"server\":\"::1\",\"serverPort\":53,\"timestampNs\":\"2000000000\","
             "\"pid\":\"44\",\"process\":\"client\"}");
        QTRY_COMPARE(processFor(QStringLiteral("example.net"), 7), QStringLiteral("client"));
        QCOMPARE(processFor(QStringLiteral("example.net"), 8), QStringLiteral("44"));
        {
            const QSignalBlocker blocker(start);
            start->setChecked(false);
        }
        capture->closeWriteChannel();
        QVERIFY(capture->waitForFinished());
    }

    void dnsHistoryCopiesSelectedRowsAndClickedColumn()
    {
        QStandardItemModel model(2, 2);
        model.setItem(0, 0, new QStandardItem(QStringLiteral("alpha.example")));
        model.setItem(0, 1, new QStandardItem(QStringLiteral("falkon")));
        model.setItem(1, 0, new QStandardItem(QStringLiteral("beta.example")));
        model.setItem(1, 1, new QStandardItem(QStringLiteral("resolver")));
        MainWindow window;
        auto *tabs = window.findChild<QTabWidget *>();
        auto *table = window.findChild<QTableView *>(QStringLiteral("dnsPeepTable"));
        QVERIFY(tabs && table);
        table->setModel(&model);
        tabs->setCurrentIndex(1);
        window.show();
        table->selectAll();
        const QPoint position = table->visualRect(model.index(1, 1)).center();
        QCOMPARE(table->indexAt(position), model.index(1, 1));

        const auto copy = [&](const QString &label) {
            bool triggered = false;
            QTimer timer;
            timer.setSingleShot(true);
            connect(&timer, &QTimer::timeout, &timer, [&] {
                if (auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget())) {
                    for (auto *action : menu->actions()) {
                        if (action->text() == label) {
                            action->trigger();
                            triggered = true;
                            break;
                        }
                    }
                    menu->close();
                }
            });
            timer.start(0);
            QContextMenuEvent event(QContextMenuEvent::Mouse, position,
                                    table->viewport()->mapToGlobal(position));
            QApplication::sendEvent(table->viewport(), &event);
            return triggered;
        };
        QVERIFY(copy(QStringLiteral("Copy selected rows")));
        QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("alpha.example\tfalkon\nbeta.example\tresolver"));
        QVERIFY(copy(QStringLiteral("Copy column")));
        QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("falkon\nresolver"));
    }

    void connectionsProcessDetailsShowUnverifiedLiveInformation()
    {
        QStandardItemModel model(1, 11);
        model.setItem(0, 6, new QStandardItem(QString::number(getpid())));
        model.setItem(0, 7, new QStandardItem(QStringLiteral("snapshot-name")));
        MainWindow window;
        auto *table = window.findChild<QTableView *>(QStringLiteral("connections"));
        auto *dock = window.findChild<QDockWidget *>(QStringLiteral("processDetailsDock"));
        auto *details = window.findChild<QPlainTextEdit *>(QStringLiteral("processDetailsText"));
        QVERIFY(table && dock && details);
        table->setModel(&model);
        window.show();
        const QModelIndex index = model.index(0, 0);
        const QPoint position = table->visualRect(index).center();
        QCOMPARE(table->indexAt(position), index);
        bool triggered = false;
        QTimer::singleShot(0, &window, [&] {
            if (auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget())) {
                for (auto *action : menu->actions()) {
                    if (action->text() == QStringLiteral("Process details...")) {
                        action->trigger();
                        triggered = true;
                        break;
                    }
                }
                menu->close();
            }
        });
        QContextMenuEvent event(QContextMenuEvent::Mouse, position, table->viewport()->mapToGlobal(position));
        QApplication::sendEvent(table->viewport(), &event);
        QVERIFY(triggered);
        QVERIFY(dock->isVisible());
        const QString text = details->toPlainText();
        QVERIFY(text.contains(QStringLiteral("snapshot-name")));
        QVERIFY(text.contains(QStringLiteral("PIDs can be reused")));
        QVERIFY(text.contains(QStringLiteral("Executable: /")));
        QVERIFY(text.contains(QStringLiteral("Started: 20")));
    }

    void securityBaselinePersistsAndRejectsUnknownOwners()
    {
        QSettings settings;
        security::Baseline baseline;
        security::Observation outbound{QStringLiteral("outbound"), QStringLiteral("browser"),
            QStringLiteral("TCP"), QStringLiteral("8.8.8.8"), 443, 42};
        QVERIFY(!baseline.contains(outbound));
        QVERIFY(baseline.remember(outbound));
        QVERIFY(baseline.contains(outbound));
        outbound.pid = 99;
        QVERIFY(baseline.contains(outbound));
        outbound.port = 80;
        QVERIFY(!baseline.contains(outbound));
        outbound.pid = 0;
        QVERIFY(!baseline.remember(outbound));
        baseline.advance(299999);
        QVERIFY(baseline.learning());
        baseline.advance(1);
        QVERIFY(!baseline.learning());
        baseline.advance(1000000);
        QCOMPARE(baseline.learningMs, security::Baseline::learningDuration);
        baseline.save(settings);
        security::Baseline restored;
        QVERIFY(restored.load(settings));
        QCOMPARE(restored.known, baseline.known);
        QCOMPARE(restored.learningMs, baseline.learningMs);
        settings.setValue(QStringLiteral("security/known"), QStringList{QStringLiteral("invalid")});
        QVERIFY(!restored.load(settings));
    }

    void securityOverviewReadsOutboundAndSeedsListeners()
    {
        QSettings settings;
        settings.setValue(QStringLiteral("security/learningMs"), security::Baseline::learningDuration);
        security::Overview overview([] { return true; });
        overview.show();
        auto *monitor = overview.findChild<QProcess *>(QStringLiteral("securityMonitor"));
        auto *start = overview.findChild<QPushButton *>(QStringLiteral("securityStart"));
        auto *table = overview.findChild<QTableView *>(QStringLiteral("securityAlerts"));
        auto *health = overview.findChild<QLabel *>(QStringLiteral("securityHealth"));
        QVERIFY(monitor && start && table && health);
        QVERIFY(!start->isChecked());
        {
            const QSignalBlocker blocker(start);
            start->setChecked(true);
        }
        monitor->start(QStringLiteral("/bin/cat"));
        QVERIFY(monitor->waitForStarted());
        auto send = [monitor](const QByteArray &line) { monitor->write(line + '\n'); };
        send("{\"event\":\"ready\"}");
        send("{\"event\":\"outbound\",\"protocol\":\"TCP\",\"process\":\"browser\",\"pid\":42,"
             "\"local\":\"192.168.1.2\",\"localPort\":5555,\"remote\":\"8.8.8.8\",\"remotePort\":443}");
        QTRY_COMPARE(table->model()->rowCount(), 1);
        QCOMPARE(table->model()->index(0, 1).data().toString(), QStringLiteral("Outbound"));
        send("{\"event\":\"outbound\",\"protocol\":\"TCP\",\"process\":\"browser\",\"pid\":42,"
             "\"local\":\"192.168.1.2\",\"localPort\":5556,\"remote\":\"8.8.8.8\",\"remotePort\":443}");
        send("{\"event\":\"outbound\",\"protocol\":\"UDP\",\"process\":\"browser\",\"pid\":42,"
             "\"local\":\"192.168.1.2\",\"localPort\":5556,\"remote\":\"127.0.0.1\",\"remotePort\":53}");
        QTest::qWait(30);
        QCOMPARE(table->model()->rowCount(), 1);
        const QStringList existing{QStringLiteral("tcp"), QStringLiteral("0.0.0.0"), QStringLiteral("1234"),
            QStringLiteral("LISTEN"), QStringLiteral("0.0.0.0"), QStringLiteral("*"),
            QStringLiteral("42"), QStringLiteral("server"), QString()};
        overview.observeListeners({existing}, true);
        QCOMPARE(table->model()->rowCount(), 1);
        QStringList changed = existing;
        changed[2] = QStringLiteral("1235");
        overview.observeListeners({changed}, false);
        QCOMPARE(table->model()->rowCount(), 1);
        QVERIFY(health->text().contains(QStringLiteral("snapshot incomplete")));
        overview.observeListeners({changed}, true);
        QCOMPARE(table->model()->rowCount(), 2);
        QCOMPARE(table->model()->index(0, 1).data().toString(), QStringLiteral("Listener"));
        const QPoint point = table->visualRect(table->model()->index(0, 0)).center();
        bool marked = false;
        QTimer::singleShot(0, &overview, [&] {
            if (auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget())) {
                for (QAction *action : menu->actions())
                    if (action->text() == QStringLiteral("Mark selected as known")) {
                        action->trigger();
                        marked = true;
                    }
                menu->close();
            }
        });
        QContextMenuEvent event(QContextMenuEvent::Mouse, point, table->viewport()->mapToGlobal(point));
        QApplication::sendEvent(table->viewport(), &event);
        QVERIFY(marked);
        QCOMPARE(table->model()->rowCount(), 1);
        overview.observeListeners({changed}, true);
        QCOMPARE(table->model()->rowCount(), 1);
        send("{\"event\":\"loss\",\"kernel\":1,\"pending\":0}");
        QTRY_VERIFY(health->text().contains(QStringLiteral("Lost events")));
        overview.stop();
        QVERIFY(!start->isChecked());
        security::Baseline restored;
        QSettings saved;
        QVERIFY(restored.load(saved));
        QCOMPARE(restored.known.size(), 2);
    }

    void securityLearningPausesAndMalformedEventsStopMonitoring()
    {
        QSettings prefs;
        prefs.setValue(QStringLiteral("security/learningMs"), security::Baseline::learningDuration - 1000);
        security::Overview overview([] { return true; });
        auto *monitor = overview.findChild<QProcess *>(QStringLiteral("securityMonitor"));
        auto *start = overview.findChild<QPushButton *>(QStringLiteral("securityStart"));
        auto *health = overview.findChild<QLabel *>(QStringLiteral("securityHealth"));
        auto *table = overview.findChild<QTableView *>(QStringLiteral("securityAlerts"));
        {
            const QSignalBlocker blocker(start);
            start->setChecked(true);
        }
        monitor->start(QStringLiteral("/bin/cat"));
        QVERIFY(monitor->waitForStarted());
        monitor->write("{\"event\":\"ready\"}\n"
                       "{\"event\":\"outbound\",\"protocol\":\"TCP\",\"process\":\"browser\",\"pid\":42,"
                       "\"local\":\"192.168.1.2\",\"localPort\":5555,\"remote\":\"8.8.8.8\",\"remotePort\":443}\n"
                       "{\"event\":\"warning\",\"message\":\"missing hook\"}\n");
        QTRY_VERIFY(health->text().contains(QStringLiteral("Learning paused")));
        QTest::qWait(1200);
        QCOMPARE(table->model()->rowCount(), 0);
        overview.stop();
        security::Baseline restored;
        QSettings saved;
        QVERIFY(restored.load(saved));
        QVERIFY(restored.learning());
        QCOMPARE(restored.known.size(), 1);
        {
            const QSignalBlocker blocker(start);
            start->setChecked(true);
        }
        monitor->start(QStringLiteral("/bin/cat"));
        QVERIFY(monitor->waitForStarted());
        monitor->write("{\"event\":\"ready\"}\n{\"event\":\"outbound\",\"protocol\":\"TCP\"}\n");
        QTRY_VERIFY(!start->isChecked());
        QVERIFY(health->text().contains(QStringLiteral("Invalid outbound")));
    }

    void securityNotificationsAreOptInAndRateLimited()
    {
        auto bus = QDBusConnection::sessionBus();
        if (!bus.isConnected() || !bus.registerService(QStringLiteral("org.freedesktop.Notifications")))
            QSKIP("Requires a private D-Bus session without a notification service");
        FakeNotifications service;
        QVERIFY(bus.registerObject(QStringLiteral("/org/freedesktop/Notifications"), &service,
                                   QDBusConnection::ExportAllSlots));
        QSettings prefs;
        prefs.setValue(QStringLiteral("security/learningMs"), security::Baseline::learningDuration);
        {
            security::Overview overview([] { return true; });
            auto *monitor = overview.findChild<QProcess *>(QStringLiteral("securityMonitor"));
            auto *start = overview.findChild<QPushButton *>(QStringLiteral("securityStart"));
            {
                const QSignalBlocker blocker(start);
                start->setChecked(true);
            }
            monitor->start(QStringLiteral("/bin/cat"));
            QVERIFY(monitor->waitForStarted());
            monitor->write("{\"event\":\"ready\"}\n"
                           "{\"event\":\"outbound\",\"protocol\":\"TCP\",\"process\":\"browser\",\"pid\":42,"
                           "\"local\":\"192.168.1.2\",\"localPort\":5555,\"remote\":\"8.8.8.8\",\"remotePort\":443}\n");
            QTest::qWait(1200);
            QCOMPARE(service.calls, 0);
            overview.stop();
        }
        prefs.setValue(QStringLiteral("security/notifications"), true);
        {
            security::Overview overview([] { return true; });
            auto *monitor = overview.findChild<QProcess *>(QStringLiteral("securityMonitor"));
            auto *start = overview.findChild<QPushButton *>(QStringLiteral("securityStart"));
            {
                const QSignalBlocker blocker(start);
                start->setChecked(true);
            }
            monitor->start(QStringLiteral("/bin/cat"));
            QVERIFY(monitor->waitForStarted());
            monitor->write("{\"event\":\"ready\"}\n"
                           "{\"event\":\"outbound\",\"protocol\":\"TCP\",\"process\":\"browser\",\"pid\":42,"
                           "\"local\":\"192.168.1.2\",\"localPort\":5555,\"remote\":\"8.8.8.8\",\"remotePort\":443}\n");
            QTRY_COMPARE(service.calls, 1);
            QVERIFY(!service.body.contains(QStringLiteral("8.8.8.8")));
            QVERIFY(!service.body.contains(QStringLiteral("browser")));
            monitor->write("{\"event\":\"outbound\",\"protocol\":\"TCP\",\"process\":\"browser\",\"pid\":42,"
                           "\"local\":\"192.168.1.2\",\"localPort\":5555,\"remote\":\"1.1.1.1\",\"remotePort\":443}\n");
            QTest::qWait(1200);
            QCOMPARE(service.calls, 1);
            overview.stop();
        }
        bus.unregisterObject(QStringLiteral("/org/freedesktop/Notifications"));
        bus.unregisterService(QStringLiteral("org.freedesktop.Notifications"));
    }

    void securitySettingsCanDisablePersistentStorage()
    {
        QSettings prefs;
        security::Baseline baseline;
        QVERIFY(baseline.remember({QStringLiteral("outbound"), QStringLiteral("browser"),
            QStringLiteral("TCP"), QStringLiteral("8.8.8.8"), 443, 42}));
        baseline.save(prefs);
        security::Overview overview([] { return true; });
        auto *settings = overview.findChild<QPushButton *>(QStringLiteral("securitySettings"));
        QVERIFY(settings);
        bool changed = false;
        QTimer::singleShot(0, &overview, [&] {
            if (auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget())) {
                auto *persistent = dialog->findChild<QCheckBox *>(QStringLiteral("securityPersistent"));
                auto *retention = dialog->findChild<QSpinBox *>(QStringLiteral("securityRetention"));
                if (persistent && retention) {
                    persistent->setChecked(false);
                    retention->setValue(2);
                    changed = true;
                    dialog->accept();
                } else {
                    dialog->reject();
                }
            }
        });
        settings->click();
        QVERIFY(changed);
        QSettings saved;
        QVERIFY(!saved.contains(QStringLiteral("security/known")));
        QCOMPARE(saved.value(QStringLiteral("security/retentionHours")).toInt(), 2);
        QVERIFY(!saved.value(QStringLiteral("security/persistent")).toBool());
        auto *health = overview.findChild<QLabel *>(QStringLiteral("securityHealth"));
        QVERIFY(health->text().contains(QStringLiteral("1 known entries")));
    }

    void dnsHistoryWhoisOffersOnlyPublicAnswers()
    {
        QStandardItemModel model(1, 7);
        model.setItem(0, 6, new QStandardItem(
            QStringLiteral("A: 20.26.156.210, A: 10.1.2.3, AAAA: 2606:4700::1111")));
        MainWindow window;
        auto *tabs = window.findChild<QTabWidget *>();
        auto *table = window.findChild<QTableView *>(QStringLiteral("dnsPeepTable"));
        QVERIFY(tabs && table);
        table->setModel(&model);
        tabs->setCurrentIndex(1);
        window.show();
        const auto index = model.index(0, 6);
        table->scrollTo(index);
        const auto position = table->visualRect(index).center();
        QCOMPARE(table->indexAt(position), index);

        QStringList addresses;
        QTimer::singleShot(0, &window, [&] {
            if (auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget())) {
                for (auto *action : menu->actions()) {
                    if (action->text() == QStringLiteral("WHOIS lookup...") && action->menu()) {
                        for (auto *lookup : action->menu()->actions())
                            addresses << lookup->text();
                    }
                }
                menu->close();
            }
        });
        QContextMenuEvent event(QContextMenuEvent::Mouse, position, table->viewport()->mapToGlobal(position));
        QApplication::sendEvent(table->viewport(), &event);
        QCOMPARE(addresses, (QStringList{QStringLiteral("20.26.156.210"), QStringLiteral("2606:4700::1111")}));
    }

    void processBandwidthTabAndControlsExist()
    {
        MainWindow window;
        window.show();
        auto *tabs = window.findChild<QTabWidget *>();
        auto *table = window.findChild<QTreeView *>(QStringLiteral("bandwidthTable"));
        auto *group = window.findChild<QCheckBox *>(QStringLiteral("bandwidthGroup"));
        auto *filter = window.findChild<QLineEdit *>(QStringLiteral("bandwidthFilter"));
        auto *interface = window.findChild<QComboBox *>(QStringLiteral("bandwidthInterface"));
        auto *start = window.findChild<QPushButton *>(QStringLiteral("bandwidthStart"));
        auto *clear = window.findChild<QPushButton *>(QStringLiteral("bandwidthClear"));
        auto *exportButton = window.findChild<QPushButton *>(QStringLiteral("bandwidthExport"));
        auto *status = window.findChild<QLabel *>(QStringLiteral("bandwidthStatus"));
        QVERIFY(tabs && table && group && filter && interface && start && clear && exportButton && status);
        QVERIFY(!window.findChild<QCheckBox *>(QStringLiteral("bandwidthUdp")));
        QVERIFY(!group->isChecked());
        QCOMPARE(tabs->tabText(2), QStringLiteral("Process Bandwidth"));
        QCOMPARE(table->model()->columnCount(), 11);
        QCOMPARE(table->model()->headerData(8, Qt::Horizontal).toString(), QStringLiteral("Traffic"));
        QCOMPARE(table->model()->headerData(0, Qt::Horizontal).toString(), QStringLiteral("Process"));
        QCOMPARE(table->model()->headerData(4, Qt::Horizontal).toString(), QStringLiteral("Sent"));
        QCOMPARE(table->model()->headerData(7, Qt::Horizontal).toString(), QStringLiteral("Total received"));
        QCOMPARE(table->contextMenuPolicy(), Qt::CustomContextMenu);
        QCOMPARE(interface->itemData(0).toString(), QStringLiteral("*"));
        QVERIFY(!start->isChecked());
        const bool installed = QFileInfo(QStringLiteral(NETACTVIEW_BANDWIDTH_PATH)).exists();
        QCOMPARE(start->isEnabled(), installed);
        if (!installed)
            QVERIFY(status->text().contains(QStringLiteral("Install or update privileged helpers")));
    }

    void processBandwidthHelpDescribesPrivileges()
    {
        MainWindow window;
        auto *action = window.findChild<QAction *>(QStringLiteral("bandwidthHelp"));
        QVERIFY(action);
        bool seen = false;
        QTimer::singleShot(0, &window, [&] {
            auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
            auto *content = dialog ? dialog->findChild<QTextBrowser *>(QStringLiteral("helpContent")) : nullptr;
            if (!content)
                return;
            const QString text = content->toPlainText();
            seen = text.contains(QStringLiteral("eBPF")) &&
                   text.contains(QStringLiteral("active shared privileged session")) &&
                   text.contains(QStringLiteral("Packet contents are never read")) &&
                   text.contains(QStringLiteral("Kernel (no process)")) &&
                   text.contains(QStringLiteral("ping"));
            dialog->accept();
        });
        action->trigger();
        QVERIFY(seen);
    }

    void helpNavigationAndActivity()
    {
        MainWindow window;
        auto *action = window.findChild<QAction *>(QStringLiteral("helpContents"));
        QVERIFY(action);
        QCOMPARE(action->shortcut(), QKeySequence(QKeySequence::HelpContents));
        bool seen = false;
        QTimer::singleShot(0, &window, [&] {
            auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
            auto *navigation = dialog ? dialog->findChild<QListWidget *>(QStringLiteral("helpNavigation")) : nullptr;
            auto *content = dialog ? dialog->findChild<QTextBrowser *>(QStringLiteral("helpContent")) : nullptr;
            if (!navigation || !content)
                return;
            const bool startsAtOverview = content->toPlainText().contains(QStringLiteral("Getting started"));
            navigation->setFocus();
            QTest::keyClick(navigation, Qt::Key_Down);
            const bool connections = content->toPlainText().contains(QStringLiteral("ICMP is not part"));
            QTest::keyClick(navigation, Qt::Key_Down);
            const QString text = content->toPlainText();
            seen = startsAtOverview && connections &&
                   text.contains(QStringLiteral("five seconds")) &&
                   text.contains(QStringLiteral("UDP, ICMP and ICMPv6")) &&
                   text.contains(QStringLiteral("not connections")) &&
                   text.contains(QStringLiteral("4096")) &&
                   text.contains(QStringLiteral("case-sensitive")) &&
                   text.contains(QStringLiteral("Unknown owners"));
            dialog->accept();
        });
        action->trigger();
        QVERIFY(seen);
    }

    void helpDirectTopicsAndAboutVersion()
    {
        MainWindow window;
        const QString oldVersion = QCoreApplication::applicationVersion();
        QCoreApplication::setApplicationVersion(QStringLiteral("9.8.7"));
        const QList<QPair<QString, QString>> entries{
            {QStringLiteral("connectionsHelp"), QStringLiteral("ICMP is not part")},
            {QStringLiteral("activityHelp"), QStringLiteral("five seconds")},
            {QStringLiteral("aboutHelp"), QStringLiteral("version 9.8.7")},
        };
        bool allSeen = true;
        for (const auto &entry : entries) {
            auto *action = window.findChild<QAction *>(entry.first);
            if (!action) {
                allSeen = false;
                continue;
            }
            QTimer::singleShot(0, &window, [&] {
                auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
                auto *content = dialog ? dialog->findChild<QTextBrowser *>(QStringLiteral("helpContent")) : nullptr;
                allSeen = allSeen && content && content->toPlainText().contains(entry.second);
                if (dialog)
                    dialog->accept();
            });
            action->trigger();
        }
        QCoreApplication::setApplicationVersion(oldVersion);
        QVERIFY(allSeen);
    }

    void processBandwidthMonitorsLiveTraffic()
    {
        if (qEnvironmentVariable("NETACTVIEW_TEST_BANDWIDTH_GUI") != QLatin1String("1"))
            QSKIP("Requires installed helpers and a test pkexec");
        MainWindow window;
        window.show();
        auto *table = window.findChild<QTreeView *>(QStringLiteral("bandwidthTable"));
        auto *interface = window.findChild<QComboBox *>(QStringLiteral("bandwidthInterface"));
        auto *start = window.findChild<QPushButton *>(QStringLiteral("bandwidthStart"));
        auto *status = window.findChild<QLabel *>(QStringLiteral("bandwidthStatus"));
        auto *group = window.findChild<QCheckBox *>(QStringLiteral("bandwidthGroup"));
        auto *connections = window.findChild<QTableView *>(QStringLiteral("connections"));
        QVERIFY(table && interface && start && status && group && connections);
        QVERIFY2(start->isEnabled(), qPrintable(status->text()));
        const int loopback = interface->findData(QStringLiteral("lo"));
        QVERIFY(loopback > 0);
        interface->setCurrentIndex(loopback);
        QTimer confirm;
        connect(&confirm, &QTimer::timeout, &window, [] {
            if (auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
                if (dialog->standardButtons() & QMessageBox::Yes)
                    dialog->button(QMessageBox::Yes)->click();
                else
                    QFAIL(qPrintable(dialog->text()));
            }
        });
        confirm.start(20);
        start->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("Rows appear")), 10000);
        QVERIFY(!interface->isEnabled());
        QCOMPARE(start->text(), QStringLiteral("Stop monitoring"));

        const int server = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t length = sizeof address;
        QVERIFY(server >= 0 && bind(server, reinterpret_cast<sockaddr *>(&address), sizeof address) == 0 &&
                listen(server, 1) == 0 &&
                getsockname(server, reinterpret_cast<sockaddr *>(&address), &length) == 0);
        const int client = socket(AF_INET, SOCK_STREAM, 0);
        QVERIFY(client >= 0 && ::connect(client, reinterpret_cast<sockaddr *>(&address), sizeof address) == 0);
        const int peer = accept(server, nullptr, nullptr);
        QVERIFY(peer >= 0);
        const QString pid = QString::number(getpid());
        auto findRow = [&] {
            for (int row = 0; row < table->model()->rowCount(); ++row)
                if (table->model()->index(row, 1).data().toString() == pid)
                    return row;
            return -1;
        };
        QByteArray payload(65536, 'x');
        char sink[65536];
        QElapsedTimer elapsed;
        elapsed.start();
        int matchingConnections = 0;
        auto observedRates = [&] {
            matchingConnections = 0;
            for (int row = 0; row < connections->model()->rowCount(); ++row) {
                if (connections->model()->index(row, 6).data().toString() != pid ||
                    connections->model()->index(row, 4).data().toString() != QStringLiteral("127.0.0.1") ||
                    connections->model()->index(row, 3).data().toString() != QStringLiteral("ESTABLISHED"))
                    continue;
                const QModelIndex sent = connections->model()->index(row, 12);
                const QModelIndex received = connections->model()->index(row, 13);
                if (sent.data(Qt::UserRole).toDouble() > 0 && received.data(Qt::UserRole).toDouble() > 0 &&
                    !sent.data(Qt::DecorationRole).value<QIcon>().isNull() &&
                    !received.data(Qt::DecorationRole).value<QIcon>().isNull())
                    ++matchingConnections;
            }
            return matchingConnections >= 2;
        };
        while ((findRow() < 0 || !observedRates()) && elapsed.elapsed() < 15000) {
            QVERIFY(::send(client, payload.constData(), payload.size(), 0) > 0);
            while (::recv(peer, sink, sizeof sink, MSG_DONTWAIT) > 0) {}
            QTest::qWait(50);
        }
        QVERIFY2(observedRates(), "matching connection rows should display active process-and-IP rates");
        ::close(peer);
        ::close(client);
        ::close(server);
        const int row = findRow();
        QVERIFY2(row >= 0, qPrintable(status->text()));
        QCOMPARE(table->model()->index(row, 2).data().toString(), QStringLiteral("root"));
        QCOMPARE(table->model()->index(row, 3).data().toString(), QStringLiteral("lo"));
        QCOMPARE(table->model()->index(row, 9).data().toString(), QStringLiteral("Active"));
        QVERIFY(table->model()->index(row, 6).data(Qt::UserRole).toULongLong() > 0);
        QVERIFY(table->model()->index(row, 8).data().toString().endsWith(QLatin1Char('%')));
        const QModelIndex process = table->model()->index(row, 0);
        QTRY_VERIFY_WITH_TIMEOUT(table->model()->rowCount(process) > 0, 5000);
        QCOMPARE(table->model()->index(0, 0, process).data().toString(), QStringLiteral("127.0.0.1"));
        QVERIFY(table->model()->index(0, 6, process).data(Qt::UserRole).toULongLong() > 0);

        group->setChecked(true);
        bool grouped = false;
        for (int top = 0; top < table->model()->rowCount(); ++top) {
            const QModelIndex name = table->model()->index(top, 0);
            if (name.data().toString().startsWith(QStringLiteral("python")) ||
                name.data().toString() == QStringLiteral("qt-ui-test")) {
                grouped = table->model()->index(top, 2).data().toString() == QStringLiteral("root") &&
                          table->model()->rowCount(name) > 0;
            }
        }
        QVERIFY(grouped);
        group->setChecked(false);
        confirm.stop();
        start->click();
        QTRY_COMPARE_WITH_TIMEOUT(start->text(), QStringLiteral("Start monitoring"), 5000);
        QCOMPARE(status->text(), QStringLiteral("Monitoring stopped."));
        const int stoppedRow = findRow();
        QVERIFY(stoppedRow >= 0);
        QCOMPARE(table->model()->index(stoppedRow, 9).data().toString(), QStringLiteral("Stopped"));
    }

    void csvEscapesUntrustedText()
    {
        QCOMPARE(csvField("a,b\"c\n"), QString("\"a,b\"\"c\n\""));
        QCOMPARE(csvField("  =1+1"), QString("\"'  =1+1\""));
        QCOMPARE(csvField("\ttext"), QString("\"'\ttext\""));
        QCOMPARE(csvField("normal"), QString("\"normal\""));
    }

    void stagesInstallerWithAccessiblePermissions()
    {
        QTemporaryDir sourceDir;
        QTemporaryDir stagingDir;
        QVERIFY(sourceDir.isValid());
        QVERIFY(stagingDir.isValid());
        const QString source = sourceDir.filePath(QStringLiteral("helper"));
        QFile input(source);
        QVERIFY(input.open(QIODevice::WriteOnly));
        QCOMPARE(input.write("test helper"), qint64(11));
        input.close();
        QString error;
        const QString staged = stageInstaller(source, stagingDir, error);
        QVERIFY2(!staged.isEmpty(), qPrintable(error));
        QFile output(staged);
        QVERIFY(output.open(QIODevice::ReadOnly));
        QCOMPARE(output.readAll(), QByteArray("test helper"));
        const auto dirMode = QFile::permissions(stagingDir.path());
        QVERIFY(dirMode & QFile::ExeOther);
        QVERIFY(!(dirMode & QFile::WriteOther));
        const auto fileMode = QFile::permissions(staged);
        QVERIFY(fileMode & QFile::ExeOther);
        QVERIFY(!(fileMode & QFile::WriteOther));
        const QString missing = stageInstaller(sourceDir.filePath(QStringLiteral("missing")), stagingDir, error);
        QVERIFY(missing.isEmpty());
        QVERIFY(!error.isEmpty());
    }

    void installsAllBundledHelpersWithPolkit()
    {
        const QString helperPath = qEnvironmentVariable("NETACTVIEW_TEST_INSTALL_DNS_HISTORY");
        if (helperPath.isEmpty())
            QSKIP("No separately configured polkit installation test");
        QTemporaryDir appDir;
        QVERIFY(appDir.isValid());
        QVERIFY(QDir().mkpath(appDir.filePath(QStringLiteral("shared/libexec"))));
        QVERIFY(QFile::copy(helperPath, appDir.filePath(QStringLiteral("shared/libexec/netactview-dns-history"))));
        const QByteArray oldSharunDir = qgetenv("SHARUN_DIR");
        const bool hadSharunDir = qEnvironmentVariableIsSet("SHARUN_DIR");
        struct RestoreEnv {
            QByteArray value;
            bool existed;
            ~RestoreEnv() { if (existed) qputenv("SHARUN_DIR", value); else qunsetenv("SHARUN_DIR"); }
        } restore{oldSharunDir, hadSharunDir};
        qputenv("SHARUN_DIR", QFile::encodeName(appDir.path()));
        MainWindow window;
        window.show();
        auto *action = window.findChild<QAction *>(QStringLiteral("installPrivilegedHelper"));
        QVERIFY(action);
        bool confirmed = false, completed = false;
        QString failure;
        QTimer dialogs;
        connect(&dialogs, &QTimer::timeout, &window, [&] {
            auto *dialog = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
            if (!dialog) return;
            if (dialog->standardButtons() & QMessageBox::Yes) {
                confirmed = true;
                dialog->button(QMessageBox::Yes)->click();
            } else {
                completed = true;
                if (dialog->icon() != QMessageBox::Information)
                    failure = dialog->text();
                dialog->accept();
            }
        });
        dialogs.start(50);
        action->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(completed, 15000);
        QVERIFY(confirmed);
        QVERIFY2(failure.isEmpty(), qPrintable(failure));
    }

    void networkStatisticsTrackRatesAndCounterReset()
    {
        NetworkStatistics stats;
        QCOMPARE(stats.update(100, 200, 0),
                 QStringLiteral("Received: 0 bytes (+0 bytes/s); sent: 0 bytes (+0 bytes/s)."));
        QCOMPARE(stats.update(130, 260, 2000),
                 QStringLiteral("Received: 30 bytes (+15 bytes/s); sent: 60 bytes (+30 bytes/s)."));
        QCOMPARE(stats.update(2097282, 4194564, 4000),
                 QStringLiteral("Received: 2097182 bytes (+%1); sent: 4194364 bytes (+%2).")
                     .arg(bandwidth::formatRate(1048576), bandwidth::formatRate(2097152)));
        QCOMPARE(stats.update(1, 2, 5000),
                 QStringLiteral("Received: 0 bytes (+0 bytes/s); sent: 0 bytes (+0 bytes/s)."));
    }

    void themeFollowsPortalAndAllowsOverride()
    {
        MainWindow window;
        auto *theme = window.findChild<ThemeManager *>();
        QVERIFY(theme);
        theme->setPreference(QStringLiteral("system"));
        QVERIFY(QMetaObject::invokeMethod(theme, "settingChanged", Qt::DirectConnection,
                                         Q_ARG(QString, QStringLiteral("org.freedesktop.appearance")),
                                         Q_ARG(QString, QStringLiteral("color-scheme")),
                                         Q_ARG(QDBusVariant, QDBusVariant(QVariant::fromValue(1u)))));
        QVERIFY(qApp->palette().color(QPalette::Window).lightness() < 128);
        theme->setPreference(QStringLiteral("light"));
        QVERIFY(qApp->palette().color(QPalette::Window).lightness() >= 128);
        QCOMPARE(qApp->palette().color(QPalette::Base), QColor(QStringLiteral("#ffffff")));
        QCOMPARE(qApp->palette().color(QPalette::Text), QColor(QStringLiteral("#1f2328")));
        QCOMPARE(qApp->palette().color(QPalette::Highlight), QColor(QStringLiteral("#0969da")));
        theme->setPreference(QStringLiteral("dark"));
        QVERIFY(qApp->palette().color(QPalette::Window).lightness() < 128);
        QCOMPARE(qApp->palette().color(QPalette::Base), QColor(QStringLiteral("#0d1117")));
        QCOMPARE(qApp->palette().color(QPalette::Text), QColor(QStringLiteral("#e6edf3")));
        QCOMPARE(qApp->palette().color(QPalette::Highlight), QColor(QStringLiteral("#1f6feb")));
        theme->setPreference(QStringLiteral("system"));
        QVERIFY(QMetaObject::invokeMethod(theme, "settingChanged", Qt::DirectConnection,
                                         Q_ARG(QString, QStringLiteral("org.freedesktop.appearance")),
                                         Q_ARG(QString, QStringLiteral("color-scheme")),
                                         Q_ARG(QDBusVariant, QDBusVariant(QVariant::fromValue(2u)))));
        QVERIFY(qApp->palette().color(QPalette::Window).lightness() >= 128);
    }

    void filterTextRemainsReadableWhenThemesChange()
    {
        MainWindow window;
        window.show();
        auto *theme = window.findChild<ThemeManager *>();
        auto *filter = window.findChild<QLineEdit *>(QStringLiteral("filter"));
        QVERIFY(theme && filter);
        filter->setText(QStringLiteral("search"));
        theme->setPreference(QStringLiteral("dark"));
        QTRY_COMPARE(filter->palette().color(QPalette::Text), qApp->palette().color(QPalette::Text));
        QCOMPARE(filter->palette().color(QPalette::Base), qApp->palette().color(QPalette::Base));
        QVERIFY(filter->palette().color(QPalette::Base).lightness() < 128);
        theme->setPreference(QStringLiteral("light"));
        QTRY_VERIFY(filter->palette().color(QPalette::Text).lightness() < 128);
        QCOMPARE(filter->palette().color(QPalette::Text), qApp->palette().color(QPalette::Text));
        QCOMPARE(filter->palette().color(QPalette::Base), qApp->palette().color(QPalette::Base));
        QVERIFY(filter->palette().color(QPalette::Base).lightness() >= 128);
    }

    void hostnameColumnsAppearWhenResolutionEnabled()
    {
        const QHostInfo loopback = QHostInfo::fromName(QStringLiteral("127.0.0.1"));
        if (loopback.error() != QHostInfo::NoError || loopback.hostName().isEmpty())
            QSKIP("Loopback reverse lookup is unavailable on this system");
        int listener = socket(AF_INET, SOCK_STREAM, 0);
        QVERIFY(listener >= 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        QCOMPARE(bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)), 0);
        QCOMPARE(listen(listener, 1), 0);
        socklen_t length = sizeof(address);
        QCOMPARE(getsockname(listener, reinterpret_cast<sockaddr *>(&address), &length), 0);
        int client = socket(AF_INET, SOCK_STREAM, 0);
        QVERIFY(client >= 0);
        QCOMPARE(::connect(client, reinterpret_cast<sockaddr *>(&address), sizeof(address)), 0);

        MainWindow window;
        window.show();
        auto *table = window.findChild<QTableView *>(QStringLiteral("connections"));
        auto *filter = window.findChild<QLineEdit *>(QStringLiteral("filter"));
        auto *dns = window.findChild<QAction *>(QStringLiteral("resolveHostNames"));
        auto *remote = window.findChild<QAction *>(QStringLiteral("column10"));
        QVERIFY(table && filter && dns && remote);
        QVERIFY(!table->isColumnHidden(10));
        remote->setChecked(false);
        QVERIFY(table->isColumnHidden(10));
        filter->setText(QString::number(ntohs(address.sin_port)));
        dns->setChecked(true);
        QVERIFY(!table->isColumnHidden(10));
        auto resolvedRemote = [&]() {
            for (int row = 0; row < table->model()->rowCount(); ++row) {
                if (table->model()->index(row, 4).data().toString() == QStringLiteral("127.0.0.1") &&
                    table->model()->index(row, 10).data().toString() == loopback.hostName())
                    return true;
            }
            return false;
        };
        QTRY_VERIFY_WITH_TIMEOUT(resolvedRemote(), 10000);
        dns->setChecked(false);
        QCOMPARE(close(client), 0);
        QCOMPARE(close(listener), 0);
    }

    void themeReceivesPortalUpdates()
    {
        qRegisterMetaType<QDBusVariant>();
        QDBusConnection bus = QDBusConnection::sessionBus();
        if (!bus.isConnected() || !bus.registerService(QStringLiteral("org.freedesktop.portal.Desktop")))
            QSKIP("A private D-Bus session is required for the portal test");
        FakePortal portal;
        QVERIFY(bus.registerObject(QStringLiteral("/org/freedesktop/portal/desktop"), &portal,
                                   QDBusConnection::ExportAllSlots | QDBusConnection::ExportAllSignals));
        {
            MainWindow window;
            auto *theme = window.findChild<ThemeManager *>();
            QVERIFY(theme);
            theme->setPreference(QStringLiteral("system"));
            QTRY_VERIFY_WITH_TIMEOUT(qApp->palette().color(QPalette::Window).lightness() < 128, 3000);
            emit portal.SettingChanged(QStringLiteral("org.freedesktop.appearance"),
                                       QStringLiteral("color-scheme"), QDBusVariant(QVariant::fromValue(2u)));
            QTRY_VERIFY_WITH_TIMEOUT(qApp->palette().color(QPalette::Window).lightness() >= 128, 3000);
        }
        bus.unregisterObject(QStringLiteral("/org/freedesktop/portal/desktop"));
        bus.unregisterService(QStringLiteral("org.freedesktop.portal.Desktop"));
    }

    void systemLightOverridesInitiallyDarkPalette()
    {
        const QPalette original = qApp->palette();
        QPalette dark = original;
        dark.setColor(QPalette::Window, Qt::black);
        qApp->setPalette(dark);
        {
            MainWindow window;
            auto *theme = window.findChild<ThemeManager *>();
            QVERIFY(theme);
            theme->setPreference(QStringLiteral("system"));
            QVERIFY(QMetaObject::invokeMethod(theme, "settingChanged", Qt::DirectConnection,
                                             Q_ARG(QString, QStringLiteral("org.freedesktop.appearance")),
                                             Q_ARG(QString, QStringLiteral("color-scheme")),
                                             Q_ARG(QDBusVariant, QDBusVariant(QVariant::fromValue(2u)))));
            QVERIFY(qApp->palette().color(QPalette::Window).lightness() >= 128);
        }
        qApp->setPalette(original);
    }

    void themeUsesKdeColorsWhenPortalHasNoPreference()
    {
        QTemporaryDir config;
        QVERIFY(config.isValid());
        const QByteArray oldConfig = qgetenv("XDG_CONFIG_HOME");
        const bool hadConfig = qEnvironmentVariableIsSet("XDG_CONFIG_HOME");
        const QPalette original = qApp->palette();
        struct Restore {
            QByteArray oldConfig;
            bool hadConfig;
            QPalette palette;
            ~Restore() {
                if (hadConfig) qputenv("XDG_CONFIG_HOME", oldConfig);
                else qunsetenv("XDG_CONFIG_HOME");
                QStandardPaths::setTestModeEnabled(true);
                qApp->setPalette(palette);
            }
        } restore{oldConfig, hadConfig, original};
        qputenv("XDG_CONFIG_HOME", QFile::encodeName(config.path()));
        QStandardPaths::setTestModeEnabled(false);
        QCOMPARE(QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation), config.path());
        QFile kde(config.filePath(QStringLiteral("kdeglobals")));
        QVERIFY(kde.open(QIODevice::WriteOnly));
        QCOMPARE(kde.write("[Colors:Window]\nBackgroundNormal=49,54,59\n"), qint64(42));
        kde.close();
        MainWindow window;
        auto *theme = window.findChild<ThemeManager *>();
        QVERIFY(theme);
        theme->setPreference(QStringLiteral("system"));
        QVERIFY(qApp->palette().color(QPalette::Window).lightness() < 128);
        QVERIFY(kde.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QVERIFY(kde.write("[Colors:Window]\nBackgroundNormal=240,240,240\n") > 0);
        kde.close();
        QVERIFY(QMetaObject::invokeMethod(theme, "refresh", Qt::DirectConnection));
        QVERIFY(qApp->palette().color(QPalette::Window).lightness() >= 128);
    }

    void showsAndFiltersLiveSocket()
    {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        QVERIFY(fd >= 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        QCOMPARE(bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)), 0);
        socklen_t length = sizeof(address);
        QCOMPARE(getsockname(fd, reinterpret_cast<sockaddr *>(&address), &length), 0);
        QCOMPARE(listen(fd, 1), 0);
        struct stat socketStat{};
        QCOMPARE(fstat(fd, &socketStat), 0);

        MainWindow window;
        window.show();
        auto *table = window.findChild<QTableView *>("connections");
        auto *filter = window.findChild<QLineEdit *>("filter");
        QVERIFY(table);
        QVERIFY(filter);
        QCOMPARE(table->model()->headerData(11, Qt::Horizontal).toString(), QStringLiteral("Socket"));
        QCOMPARE(table->model()->headerData(12, Qt::Horizontal).toString(), QStringLiteral("Sent to IP"));
        QCOMPARE(table->model()->headerData(13, Qt::Horizontal).toString(), QStringLiteral("Received from IP"));
        const QString port = QString::number(ntohs(address.sin_port));
        filter->setText(port);
        QTRY_VERIFY_WITH_TIMEOUT(table->model()->rowCount() > 0, 10000);
        bool found = false;
        for (int row = 0; row < table->model()->rowCount(); ++row) {
            if (table->model()->index(row, 2).data().toString() == port &&
                table->model()->index(row, 6).data().toString() == QString::number(getpid())) {
                QCOMPARE(table->model()->index(row, 11).data().toString(),
                         QString::number(socketStat.st_ino));
                QCOMPARE(table->model()->index(row, 12).data().toString(), QStringLiteral("-"));
                QCOMPARE(table->model()->index(row, 13).data().toString(), QStringLiteral("-"));
                found = true;
            }
        }
        QVERIFY(found);
        filter->setText("netactview-test-nonexistent-filter");
        QCOMPARE(table->model()->rowCount(), 0);
        QCOMPARE(close(fd), 0);
    }

    void showsProcessAddressRatesOnMatchingConnections()
    {
        const int server = socket(AF_INET, SOCK_STREAM, 0);
        QVERIFY(server >= 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        QCOMPARE(bind(server, reinterpret_cast<sockaddr *>(&address), sizeof address), 0);
        QCOMPARE(listen(server, 1), 0);
        socklen_t length = sizeof address;
        QCOMPARE(getsockname(server, reinterpret_cast<sockaddr *>(&address), &length), 0);
        const int client = socket(AF_INET, SOCK_STREAM, 0);
        QVERIFY(client >= 0);
        QCOMPARE(::connect(client, reinterpret_cast<sockaddr *>(&address), sizeof address), 0);
        const int peer = accept(server, nullptr, nullptr);
        QVERIFY(peer >= 0);

        MainWindow window;
        window.show();
        auto *table = window.findChild<QTableView *>(QStringLiteral("connections"));
        auto *start = window.findChild<QPushButton *>(QStringLiteral("bandwidthStart"));
        auto *monitor = window.findChild<PrivilegedProcess *>(QStringLiteral("bandwidthMonitor"));
        QVERIFY(table && start && monitor);
        const QString pid = QString::number(getpid());
        auto matchingRows = [&] {
            QList<int> rows;
            for (int row = 0; row < table->model()->rowCount(); ++row) {
                if (table->model()->index(row, 6).data().toString() == pid &&
                    table->model()->index(row, 4).data().toString() == QStringLiteral("127.0.0.1") &&
                    table->model()->index(row, 3).data().toString() == QStringLiteral("ESTABLISHED"))
                    rows << row;
            }
            return rows;
        };
        QTRY_COMPARE_WITH_TIMEOUT(matchingRows().size(), 2, 10000);
        {
            const QSignalBlocker blocker(start);
            start->setChecked(true);
        }
        monitor->brokerMode = true;
        const QByteArray records =
            "{\"ready\":true}\n{\"event\":\"set\",\"id\":1,\"name\":\"test\",\"pid\":" +
            pid.toUtf8() + ",\"uid\":0,\"device\":\"lo\",\"sent\":100,\"received\":200,"
            "\"sentRate\":100,\"receivedRate\":200}\n"
            "{\"event\":\"remote\",\"id\":1,\"address\":\"127.0.0.1\",\"sent\":100,"
            "\"received\":200,\"sentRate\":1048576,\"receivedRate\":2097152}\n";
        monitor->acceptOutput(records, false);
        QTRY_VERIFY_WITH_TIMEOUT(table->model()->index(matchingRows().first(), 12)
                                     .data(Qt::UserRole).toDouble() == 1048576, 5000);
        for (int row : matchingRows()) {
            const QModelIndex sent = table->model()->index(row, 12);
            const QModelIndex received = table->model()->index(row, 13);
            QCOMPARE(sent.data(Qt::UserRole).toDouble(), 1048576.0);
            QCOMPARE(received.data(Qt::UserRole).toDouble(), 2097152.0);
            QCOMPARE(sent.data().toString(), bandwidth::formatRate(1048576));
            QCOMPARE(received.data().toString(), bandwidth::formatRate(2097152));
            QCOMPARE(sent.data(Qt::DecorationRole).value<QIcon>().pixmap(12, 12).toImage().pixelColor(6, 6),
                     QColor(200, 45, 45));
            QCOMPARE(received.data(Qt::DecorationRole).value<QIcon>().pixmap(12, 12).toImage().pixelColor(6, 6),
                     QColor(35, 155, 80));
        }
        monitor->acceptOutput("{\"event\":\"remote\",\"id\":1,\"address\":\"127.0.0.1\",\"sent\":100,"
                              "\"received\":200,\"sentRate\":0,\"receivedRate\":0}\n", false);
        QTRY_COMPARE_WITH_TIMEOUT(table->model()->index(matchingRows().first(), 12)
                                      .data(Qt::UserRole).toDouble(), 0.0, 5000);
        start->setChecked(false);
        for (int row : matchingRows()) {
            QCOMPARE(table->model()->index(row, 12).data().toString(), QStringLiteral("-"));
            QCOMPARE(table->model()->index(row, 13).data().toString(), QStringLiteral("-"));
        }
        QCOMPARE(close(peer), 0);
        QCOMPARE(close(client), 0);
        QCOMPARE(close(server), 0);
    }

    void tracksClosedConnectionsAndPersistsSettings()
    {
        int first = socket(AF_INET, SOCK_STREAM, 0);
        QVERIFY(first >= 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        QCOMPARE(bind(first, reinterpret_cast<sockaddr *>(&address), sizeof(address)), 0);
        QCOMPARE(listen(first, 1), 0);
        socklen_t length = sizeof(address);
        QCOMPARE(getsockname(first, reinterpret_cast<sockaddr *>(&address), &length), 0);
        const QString firstPort = QString::number(ntohs(address.sin_port));
        {
            MainWindow window;
            window.show();
            auto *table = window.findChild<QTableView *>("connections");
            auto *colors = window.findChild<QAction *>("showColors");
            auto *closed = window.findChild<QAction *>("showClosed");
            auto *caseSensitive = window.findChild<QAction *>("caseSensitiveFilter");
            auto *filter = window.findChild<QLineEdit *>("filter");
            QVERIFY(table && colors && closed && caseSensitive && filter);
            auto findPort = [table](const QString &port) {
                for (int row = 0; row < table->model()->rowCount(); ++row)
                    if (table->model()->index(row, 2).data().toString() == port)
                        return row;
                return -1;
            };
            QTRY_VERIFY_WITH_TIMEOUT(findPort(firstPort) >= 0, 10000);
            colors->setChecked(true);
            int second = socket(AF_INET, SOCK_STREAM, 0);
            QVERIFY(second >= 0);
            address.sin_port = 0;
            QCOMPARE(bind(second, reinterpret_cast<sockaddr *>(&address), sizeof(address)), 0);
            QCOMPARE(listen(second, 1), 0);
            QCOMPARE(getsockname(second, reinterpret_cast<sockaddr *>(&address), &length), 0);
            const QString secondPort = QString::number(ntohs(address.sin_port));
            QTRY_VERIFY_WITH_TIMEOUT(findPort(secondPort) >= 0, 10000);
            QVERIFY(table->model()->index(findPort(secondPort), 0).data(Qt::BackgroundRole).isValid());
            table->selectRow(findPort(secondPort));
            QTest::qWait(1300);
            QVERIFY(!table->selectionModel()->selectedRows().isEmpty());
            QCOMPARE(close(second), 0);
            QTRY_COMPARE_WITH_TIMEOUT(table->model()->index(findPort(secondPort), 3).data().toString(),
                                      QStringLiteral("CLOSED"), 10000);
            closed->setChecked(false);
            QCOMPARE(findPort(secondPort), -1);
            caseSensitive->setChecked(true);
            filter->setText(QStringLiteral("Tcp"));
            window.close();
        }
        {
            MainWindow window;
            QVERIFY(window.findChild<QAction *>("caseSensitiveFilter")->isChecked());
            QVERIFY(!window.findChild<QAction *>("showClosed")->isChecked());
            QCOMPARE(window.findChild<QLineEdit *>("filter")->text(), QStringLiteral("Tcp"));
        }
        QCOMPARE(close(first), 0);
    }

    void authorizedHelperShowsOtherUser()
    {
        const QString port = qEnvironmentVariable("NETACTVIEW_TEST_ROOT_PORT");
        const QString pid = qEnvironmentVariable("NETACTVIEW_TEST_ROOT_PID");
        if (port.isEmpty() || pid.isEmpty())
            QSKIP("No separately configured polkit integration test");
        MainWindow window;
        window.show();
        auto *table = window.findChild<QTableView *>("connections");
        auto *authorization = window.findChild<QAction *>("authorizeProcessDetails");
        QVERIFY(table);
        QVERIFY(authorization);
        auto matchingPid = [&]() {
            for (int row = 0; row < table->model()->rowCount(); ++row) {
                if (table->model()->index(row, 2).data().toString() == port)
                    return table->model()->index(row, 6).data().toString();
            }
            return QString();
        };
        auto socketVisible = [&]() {
            for (int row = 0; row < table->model()->rowCount(); ++row) {
                if (table->model()->index(row, 2).data().toString() == port)
                    return true;
            }
            return false;
        };
        QTRY_VERIFY_WITH_TIMEOUT(socketVisible(), 10000);
        QVERIFY(matchingPid().isEmpty());
        authorization->setChecked(true);
        QTRY_COMPARE_WITH_TIMEOUT(matchingPid(), pid, 15000);
        authorization->setChecked(false);
        QVERIFY(matchingPid().isEmpty());
    }
};

QTEST_MAIN(UiTest)
#include "qt_ui.moc"
