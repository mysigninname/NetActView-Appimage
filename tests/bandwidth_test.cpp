// SPDX-License-Identifier: GPL-2.0-or-later
#include "bandwidth.h"
#include "bandwidth_json.h"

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
          "keep totals when NetHogs recreates a record");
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
    check(bandwidth::programName(QStringLiteral("unknown TCP")) == QLatin1String("unknown TCP"),
          "keep unknown labels");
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
