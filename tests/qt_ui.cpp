// SPDX-License-Identifier: GPL-2.0-or-later
#include "mainwindow.h"
#include "csv.h"
#include "installer.h"
#include "registration.h"
#include "theme.h"

#include <QAbstractItemModel>
#include <QAbstractButton>
#include <QAction>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QLineEdit>
#include <QListWidget>
#include <QHostInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QMenu>
#include <QSettings>
#include <QStandardPaths>
#include <QStandardItemModel>
#include <QTemporaryDir>
#include <QFile>
#include <QFileInfo>
#include <QDBusConnection>
#include <QDBusVariant>
#include <QTableView>
#include <QTabWidget>
#include <QTextBrowser>
#include <QTreeView>
#include <QPushButton>
#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QNetworkInterface>
#include <QTimer>
#include <QSignalBlocker>
#include <QtTest>
#include <arpa/inet.h>
#include <sys/socket.h>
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

    void connectionsActivityFiltersAndAlerts()
    {
        MainWindow window;
        window.show();
        auto *table = window.findChild<QTableView *>(QStringLiteral("activityTable"));
        auto *tcp = window.findChild<QAction *>(QStringLiteral("activityProtocolTCP"));
        auto *udp = window.findChild<QAction *>(QStringLiteral("activityProtocolUDP"));
        auto *icmp6 = window.findChild<QAction *>(QStringLiteral("activityProtocolICMPv6"));
        auto *exclusions = window.findChild<QLineEdit *>(QStringLiteral("activityExclusions"));
        auto *start = window.findChild<QPushButton *>(QStringLiteral("activityStart"));
        auto *clear = window.findChild<QPushButton *>(QStringLiteral("activityClear"));
        auto *status = window.findChild<QLabel *>(QStringLiteral("activityStatus"));
        auto *monitor = window.findChild<QProcess *>(QStringLiteral("activityMonitor"));
        QVERIFY(table && tcp && udp && icmp6 && exclusions && start && clear && status && monitor);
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
        QCOMPARE(table->model()->index(0, 7).data().toString(), QStringLiteral("5000.0 ms"));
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
                   text.contains(QStringLiteral("separately authorized")) &&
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
                   text.contains(QStringLiteral("one administrator authorization")) &&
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
        QVERIFY(table && interface && start && status && group);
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
        while (findRow() < 0 && elapsed.elapsed() < 15000) {
            QVERIFY(::send(client, payload.constData(), payload.size(), 0) > 0);
            while (::recv(peer, sink, sizeof sink, MSG_DONTWAIT) > 0) {}
            QTest::qWait(50);
        }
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
        QCOMPARE(stats.update(1, 2, 3000),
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
        theme->setPreference(QStringLiteral("dark"));
        QVERIFY(qApp->palette().color(QPalette::Window).lightness() < 128);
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
        QTRY_COMPARE(filter->palette().color(QPalette::Text), QColor(Qt::white));
        QVERIFY(filter->palette().color(QPalette::Base).lightness() < 128);
        theme->setPreference(QStringLiteral("light"));
        QTRY_VERIFY(filter->palette().color(QPalette::Text).lightness() < 128);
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

        MainWindow window;
        window.show();
        auto *table = window.findChild<QTableView *>("connections");
        auto *filter = window.findChild<QLineEdit *>("filter");
        QVERIFY(table);
        QVERIFY(filter);
        const QString port = QString::number(ntohs(address.sin_port));
        filter->setText(port);
        QTRY_VERIFY_WITH_TIMEOUT(table->model()->rowCount() > 0, 10000);
        bool found = false;
        for (int row = 0; row < table->model()->rowCount(); ++row) {
            if (table->model()->index(row, 2).data().toString() == port &&
                table->model()->index(row, 6).data().toString() == QString::number(getpid())) {
                found = true;
            }
        }
        QVERIFY(found);
        filter->setText("netactview-test-nonexistent-filter");
        QCOMPARE(table->model()->rowCount(), 0);
        QCOMPARE(close(fd), 0);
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
