// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <QByteArray>
#include <QHash>
#include <QString>
#include <optional>

namespace bandwidth {
struct Event {
    enum Kind { Ready, Set, Remove } kind = Ready;
    int id = 0;
    QString name;
    qint64 pid = 0;
    quint32 uid = 0;
    QString device;
    quint64 sent = 0;
    quint64 received = 0;
    double sentRate = 0;
    double receivedRate = 0;
};

// Parses one untrusted line from netactview-bandwidth.
std::optional<Event> parseLine(const QByteArray &line, QString &error);

struct Row {
    QString key;
    QString name;
    qint64 pid = 0;
    quint32 uid = 0;
    QString device;
    quint64 sent = 0;
    quint64 received = 0;
    double sentRate = 0;
    double receivedRate = 0;
    bool active = false;
};

// Aggregates libnethogs records into session rows keyed by program, PID and user,
// keeping totals when NetHogs expires and later recreates a record.
class Tracker {
public:
    static constexpr int maximumRows = 4096;
    // Returns the key of the changed row, or an empty string when nothing changed.
    QString apply(const Event &event);
    const QHash<QString, Row> &rows() const { return rowsByKey; }
    bool overflowed() const { return overflow; }
    // Call when a helper session ends; record identifiers restart in the next session.
    void endSession();
    void clear();

private:
    struct Totals { quint64 sent = 0, received = 0; };
    void retire(int id);
    QHash<int, QString> keysById;
    QHash<QString, int> activeIdByKey;
    QHash<int, Totals> lastById;
    QHash<QString, Totals> retired;
    QHash<QString, Row> rowsByKey;
    bool overflow = false;
};

QString formatBytes(quint64 bytes);
QString formatRate(double bytesPerSecond);
QString programName(const QString &name);
}
