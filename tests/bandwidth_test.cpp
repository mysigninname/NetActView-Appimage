// SPDX-License-Identifier: GPL-2.0-or-later
#include "bandwidth.h"
#include "bandwidth_json.h"

#include <QLocale>
#include <cstdlib>
#include <iostream>

static void check(bool result, const char *description)
{
    if (!result) { std::cerr << "FAIL: " << description << '\n'; std::exit(1); }
}

static bandwidth::Event parse(const char *line)
{
    QString error;
    const auto event = bandwidth::parseLine(QByteArray(line), error);
    if (!event) { std::cerr << "FAIL: parse " << line << ": " << qPrintable(error) << '\n'; std::exit(1); }
    return *event;
}

static bool rejects(const QByteArray &line)
{
    QString error;
    return !bandwidth::parseLine(line, error) && !error.isEmpty();
}

static QByteArray set(int id, const char *name, int pid, unsigned long long sent, unsigned long long received)
{
    return QStringLiteral("{\"event\":\"set\",\"id\":%1,\"name\":\"%2\",\"pid\":%3,\"uid\":1000,"
                          "\"device\":\"wlan0\",\"sent\":%4,\"received\":%5,\"sentRate\":512,"
                          "\"receivedRate\":2048}")
        .arg(id).arg(QLatin1String(name)).arg(pid).arg(sent).arg(received).toUtf8();
}

int main()
{
    const QLocale previousLocale;
    QLocale::setDefault(QLocale::c());
    check(bandwidth::formatRate(1023) == QLatin1String("1023 bytes/s"), "rate below kB threshold");
    check(bandwidth::formatRate(1024) == QLatin1String("1.0 kB/s"), "rate at kB threshold");
    check(bandwidth::formatRate(1048575) == QLatin1String("1024.0 kB/s"), "rate below MB threshold");
    check(bandwidth::formatRate(1048576) == QLatin1String("1.0 MB/s"), "rate at MB threshold");
    check(bandwidth::formatRate(1073741824) == QLatin1String("1.0 GB/s"), "rate at GB threshold");
    QLocale::setDefault(previousLocale);

    check(parse("{\"ready\":true}").kind == bandwidth::Event::Ready, "ready message");
    const auto record = parse(set(7, "/usr/bin/falkon", 4321, 100, 200).constData());
    check(record.kind == bandwidth::Event::Set && record.id == 7 && record.pid == 4321 &&
          record.uid == 1000 && record.device == QLatin1String("wlan0") && record.sent == 100 &&
          record.received == 200 && record.sentRate == 512 && record.receivedRate == 2048,
          "parse process record");
    check(parse("{\"event\":\"remove\",\"id\":7}").kind == bandwidth::Event::Remove, "parse removal");

    check(rejects("not json"), "reject malformed JSON");
    check(rejects("{\"event\":\"remove\",\"id\":0}"), "reject invalid identifier");
    check(rejects("{\"event\":\"remove\",\"id\":1.5}"), "reject fractional identifier");
    check(rejects(set(1, "x", -1, 0, 0)), "reject negative PID");
    check(rejects(set(1, "x", 1, 0, 0).replace("\"sentRate\":512", "\"sentRate\":-1")), "reject negative rate");
    check(rejects(set(1, "x", 1, 0, 0).replace("\"uid\":1000", "\"uid\":\"1000\"")), "reject string UID");
    check(rejects(set(1, "x", 1, 0, 0).replace("}", ",\"extra\":1}")), "reject unexpected fields");
    check(rejects(set(1, "x", 1, 0, 0).replace("\"sent\":0", "\"sent\":1e300")), "reject huge counters");
    check(rejects(set(1, QByteArray(2000, 'a').constData(), 1, 0, 0)), "reject oversized names");
    check(rejects(QByteArray(9000, ' ')), "reject oversized lines");
    check(rejects("{\"event\":\"execute\",\"id\":1}"), "reject unknown events");

    bandwidth::Tracker tracker;
    const QString key = tracker.apply(parse(set(1, "/usr/bin/falkon", 10, 100, 200).constData()));
    check(!key.isEmpty() && tracker.rows().value(key).active, "create active row");
    tracker.apply(parse(set(1, "/usr/bin/falkon", 10, 150, 260).constData()));
    check(tracker.rows().value(key).sent == 150 && tracker.rows().value(key).received == 260,
          "update totals from cumulative counters");
    check(tracker.apply(parse("{\"event\":\"remove\",\"id\":1}")) == key && !tracker.rows().value(key).active &&
          tracker.rows().value(key).sentRate == 0, "idle row after removal");
    tracker.apply(parse(set(2, "/usr/bin/falkon", 10, 5, 6).constData()));
    check(tracker.rows().value(key).sent == 155 && tracker.rows().value(key).received == 266,
          "keep totals when the helper recreates a record");
    check(tracker.apply(parse(set(2, "/usr/bin/other", 11, 1, 1).constData())).isEmpty(),
          "ignore identifier reuse for a different process");
    tracker.apply(parse(set(3, "/usr/bin/falkon", 10, 10, 10).constData()));
    tracker.apply(parse(set(2, "/usr/bin/falkon", 10, 20, 20).constData()));
    check(tracker.rows().size() == 1, "one row per program, PID and user");

    tracker.endSession();
    check(!tracker.rows().value(key).active, "session end idles rows");
    const quint64 beforeRestart = tracker.rows().value(key).sent;
    tracker.apply(parse(set(1, "/usr/bin/falkon", 10, 7, 7).constData()));
    check(tracker.rows().value(key).sent == beforeRestart + 7, "restarted session reuses identifiers");

    tracker.clear();
    check(tracker.rows().isEmpty(), "clear rows");
    tracker.apply(parse(set(1, "/usr/bin/falkon", 10, 17, 9).constData()));
    check(tracker.rows().value(key).sent == 10 && tracker.rows().value(key).received == 2,
          "count only traffic after clear for active records");

    // Remote addresses: parsing and validation.
    const auto remote = parse("{\"event\":\"remote\",\"id\":5,\"address\":\"192.168.8.1\",\"sent\":10,"
                              "\"received\":20,\"sentRate\":1,\"receivedRate\":2}");
    check(remote.kind == bandwidth::Event::Remote && remote.name == QLatin1String("192.168.8.1") &&
          remote.sent == 10 && remote.received == 20, "parse remote address record");
    check(parse("{\"event\":\"remote\",\"id\":5,\"address\":\"2001:db8::1\",\"sent\":1,\"received\":1,"
                "\"sentRate\":0,\"receivedRate\":0}").name == QLatin1String("2001:db8::1"), "parse IPv6 remote");
    check(parse("{\"event\":\"remote\",\"id\":5,\"address\":\"other\",\"sent\":1,\"received\":1,"
                "\"sentRate\":0,\"receivedRate\":0}").name == QLatin1String("other"), "parse overflow bucket");
    for (const char *bad : {"192.168.8.1:53", "host.example", "<b>x</b>", "1.2.3.4 ", "2001:DB8::1"})
        check(rejects(QStringLiteral("{\"event\":\"remote\",\"id\":5,\"address\":\"%1\",\"sent\":1,"
                                     "\"received\":1,\"sentRate\":0,\"receivedRate\":0}")
                          .arg(QLatin1String(bad)).toUtf8()), "reject non-canonical remote addresses");

    auto remoteEvent = [](int id, const char *address, quint64 sent, quint64 received) {
        return parse(QStringLiteral("{\"event\":\"remote\",\"id\":%1,\"address\":\"%2\",\"sent\":%3,"
                                    "\"received\":%4,\"sentRate\":8,\"receivedRate\":9}")
                         .arg(id).arg(QLatin1String(address)).arg(sent).arg(received).toUtf8().constData());
    };
    bandwidth::Tracker liveRates;
    liveRates.apply(parse(set(1, "/usr/bin/falkon", 50, 100, 100).constData()));
    liveRates.apply(parse(set(2, "/usr/bin/falkon", 50, 50, 50).constData()));
    liveRates.apply(remoteEvent(1, "192.0.2.1", 60, 70));
    liveRates.apply(remoteEvent(2, "192.0.2.1", 20, 30));
    liveRates.apply(remoteEvent(2, "192.0.2.2", 30, 20));
    auto rates = liveRates.activeRemoteRates();
    check(rates.value(50).value("192.0.2.1").sentRate == 16 &&
          rates.value(50).value("192.0.2.1").receivedRate == 18 &&
          rates.value(50).value("192.0.2.2").sentRate == 8,
          "sum live rates by process and remote address");
    liveRates.apply(parse("{\"event\":\"remove\",\"id\":1}"));
    check(liveRates.activeRemoteRates().value(50).value("192.0.2.1").sentRate == 8,
          "exclude retired records from live rates");
    liveRates.apply(parse(set(3, "/usr/bin/other", 50, 1, 1).constData()));
    check(!liveRates.activeRemoteRates().contains(50), "omit ambiguous process identifiers");
    liveRates.apply(parse("{\"event\":\"remove\",\"id\":3}"));
    check(liveRates.activeRemoteRates().value(50).value("192.0.2.1").sentRate == 8,
          "resume rates once process identity is unambiguous");
    liveRates.endSession();
    check(liveRates.activeRemoteRates().isEmpty(), "clear live rates at session end");

    bandwidth::Tracker remotes;
    const QString firefox = remotes.apply(parse(set(1, "/usr/bin/firefox", 50, 100, 100).constData()));
    remotes.apply(remoteEvent(1, "192.0.2.1", 60, 70));
    remotes.apply(remoteEvent(1, "192.0.2.2", 40, 30));
    check(remotes.rows().value(firefox).remotes.size() == 2 &&
          remotes.rows().value(firefox).remotes.value("192.0.2.1").received == 70, "record remote addresses");
    check(remotes.apply(remoteEvent(99, "192.0.2.1", 1, 1)).isEmpty(), "ignore remotes of unknown records");
    remotes.apply(parse("{\"event\":\"remove\",\"id\":1}"));
    check(remotes.rows().value(firefox).remotes.value("192.0.2.1").receivedRate == 0, "idle remotes after removal");
    remotes.apply(parse(set(2, "/usr/bin/firefox", 50, 5, 5).constData()));
    remotes.apply(remoteEvent(2, "192.0.2.1", 5, 5));
    check(remotes.rows().value(firefox).remotes.value("192.0.2.1").sent == 65,
          "keep remote totals when the helper recreates a record");
    remotes.clear();
    remotes.apply(remoteEvent(2, "192.0.2.1", 8, 9));
    check(remotes.rows().value(firefox).remotes.value("192.0.2.1").sent == 3 &&
          !remotes.rows().value(firefox).remotes.contains("192.0.2.2"),
          "count remote traffic after clear only");

    // Kernel traffic (PID 0) gets one row per helper record and keeps its remote addresses.
    bandwidth::Tracker kernel;
    const QString kernelKey = kernel.apply(parse(set(1, "kernel", 0, 200, 300).constData()));
    kernel.apply(remoteEvent(1, "192.168.8.1", 200, 300));
    check(kernel.rows().value(kernelKey).name == QLatin1String(bandwidth::Tracker::kernelName) &&
          kernel.rows().value(kernelKey).remotes.value("192.168.8.1").received == 300, "kernel traffic row");

    // Helper warnings are reported without a record identifier.
    const auto warning = parse("{\"event\":\"warning\",\"message\":\"Some traffic was not counted.\"}");
    check(warning.kind == bandwidth::Event::Warning && warning.name == QLatin1String("Some traffic was not counted."),
          "parse warning");
    check(rejects("{\"event\":\"warning\",\"message\":1}"), "reject non-text warnings");
    check(rejects(QByteArray("{\"event\":\"warning\",\"message\":\"") + QByteArray(300, 'a') + "\"}"),
          "reject oversized warnings");
    check(rejects("{\"event\":\"warning\",\"message\":\"x\",\"id\":1}"), "reject warning extras");

    // Grouping by program keeps users apart and never merges kernel traffic with programs.
    bandwidth::Tracker programs;
    programs.apply(parse(set(1, "/tmp/.mount_a/usr/bin/falkon", 10, 1, 2).constData()));
    programs.apply(parse(set(2, "/tmp/.mount_b/usr/bin/falkon", 11, 3, 4).constData()));
    programs.apply(parse(set(3, "/usr/bin/falkon", 12, 5, 6).replace("\"uid\":1000", "\"uid\":0").constData()));
    programs.apply(parse(set(4, "kernel", 0, 7, 8).constData()));
    programs.apply(remoteEvent(1, "192.0.2.1", 1, 2));
    programs.apply(remoteEvent(2, "192.0.2.1", 3, 4));
    check(bandwidth::groupRows(programs.rows(), false).size() == 4, "one row per process when not grouped");
    const auto grouped = bandwidth::groupRows(programs.rows(), true);
    check(grouped.size() == 3, "group by program name and user");
    bool foundGroup = false;
    for (const auto &group : grouped) {
        if (group.name == QLatin1String("falkon") && group.uid == 1000) {
            foundGroup = group.pids.size() == 2 && group.paths.size() == 2 && group.traffic.sent == 4 &&
                         group.traffic.received == 6 && group.remotes.value("192.0.2.1").received == 6;
        }
    }
    check(foundGroup, "sum processes and remote addresses in a group");

    bandwidth::Tracker limited;
    for (int i = 1; i <= bandwidth::Tracker::maximumRows; ++i)
        limited.apply(parse(set(i, "p", i, 1, 1).constData()));
    check(!limited.overflowed(), "no overflow at the limit");
    check(limited.apply(parse(set(bandwidth::Tracker::maximumRows + 1, "p",
                                  bandwidth::Tracker::maximumRows + 1, 1, 1).constData())).isEmpty(),
          "ignore rows beyond the limit");
    check(limited.rows().size() == bandwidth::Tracker::maximumRows && limited.overflowed(), "bound row count");

    check(bandwidth::programName(QStringLiteral("/tmp/.mount_x/usr/bin/falkon")) == QLatin1String("falkon"),
          "show program basename");
    check(bandwidth::programName(QStringLiteral("kernel")) == QLatin1String("kernel"), "keep plain names");
    check(bandwidth_json::string("enx001122334455", 15) == "\"enx001122334455\"",
          "encode full-length interface names");
    check(bandwidth_json::string("abcdef", 3) == "\"abc\"", "truncate to the byte limit");
    check(bandwidth_json::string("caf\xc3\xa9", 4) == "\"caf\"", "do not split UTF-8 sequences");
    check(bandwidth_json::string("caf\xc3\xa9", 5) == "\"caf\xc3\xa9\"", "keep valid UTF-8");
    check(bandwidth_json::string("a\xff\"\\\n", 64) == "\"a\\ufffd\\\"\\\\\\u000a\"",
          "escape invalid bytes, quotes, backslashes and controls");
    check(bandwidth_json::string("\xed\xa0\x80", 64) == "\"\\ufffd\\ufffd\\ufffd\"", "reject surrogates");
    check(bandwidth_json::string(nullptr, 8) == "\"\"", "encode missing names");
    QString error;
    const QByteArray encoded = "{\"event\":\"set\",\"id\":1,\"name\":" +
        QByteArray::fromStdString(bandwidth_json::string("/opt/app\x01\xff", 1024)) +
        ",\"pid\":1,\"uid\":0,\"device\":\"lo\",\"sent\":0,\"received\":0,\"sentRate\":0,\"receivedRate\":0}";
    const auto decoded = bandwidth::parseLine(encoded, error);
    check(decoded && decoded->name == QStringLiteral("/opt/app\u0001\ufffd"), "GUI decodes helper strings");
    std::cout << "Bandwidth parser tests passed\n";
}
