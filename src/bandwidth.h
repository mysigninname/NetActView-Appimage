// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <QByteArray>
#include <QHash>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>
#include <optional>

namespace bandwidth {
struct Event {
    enum Kind { Ready, Set, Remove, Remote, Warning } kind = Ready;
    int id = 0;
    QString name;    // Set: process name; Remote: remote address or "other"; Warning: message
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

struct Traffic {
    quint64 sent = 0;
    quint64 received = 0;
    double sentRate = 0;
    double receivedRate = 0;
};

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
    // Traffic per remote address; ports are ignored. "other" collects overflow.
    QHash<QString, Traffic> remotes;
};

// Aggregates helper records into session rows keyed by program, PID and user.
// Totals survive the helper expiring and recreating records and helper restarts.
// Traffic of sockets no process used is reported with PID 0 as kernelName.
class Tracker {
public:
    static constexpr int maximumRows = 4096;
    static constexpr int maximumRemotesPerRow = 512;
    static constexpr const char *kernelName = "kernel";
    // Returns the key of the changed row, or an empty string when nothing changed.
    QString apply(const Event &event);
    const QHash<QString, Row> &rows() const { return rowsByKey; }
    // Current rates only, without retired totals. Ambiguous PIDs are omitted.
    QHash<qint64, QHash<QString, Traffic>> activeRemoteRates() const;
    bool overflowed() const { return overflow; }
    // Call when a helper session ends; record identifiers restart in the next session.
    void endSession();
    void clear();
    static QString rowKey(const Event &event);

private:
    struct Totals { quint64 sent = 0, received = 0; };
    struct Record {
        QString key;
        QString name;
        qint64 pid = 0;
        quint32 uid = 0;
        QString device;
        Traffic traffic;
        QHash<QString, Traffic> remotes;
    };
    void retire(int id);
    bool recompute(const QString &key);
    QHash<int, Record> records;
    QHash<QString, QSet<int>> idsByKey;
    QHash<QString, Totals> retired;
    QHash<QString, QHash<QString, Totals>> retiredRemotes;
    QHash<QString, Row> rowsByKey;
    bool overflow = false;
};

// One table row: a process, or a program combining processes of the same name and user.
struct Group {
    QString key;
    QString name;            // Short program name
    QStringList paths;       // Distinct full program names
    QVector<qint64> pids;
    quint32 uid = 0;
    bool kernel = false;     // Traffic of sockets no process used (PID 0)
    QStringList devices;
    Traffic traffic;
    bool active = false;
    QHash<QString, Traffic> remotes;
};

QVector<Group> groupRows(const QHash<QString, Row> &rows, bool byProgram);
QString formatBytes(quint64 bytes);
QString formatRate(double bytesPerSecond);
QString programName(const QString &name);
}
