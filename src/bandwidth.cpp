// SPDX-License-Identifier: GPL-2.0-or-later
#include "bandwidth.h"

#include <QCoreApplication>
#include <QHostAddress>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
#include <algorithm>
#include <cmath>

namespace bandwidth {
namespace {
constexpr double maximumExactInteger = 9007199254740992.0; // 2^53

bool integer(const QJsonObject &object, const char *name, double minimum, double maximum, double &value)
{
    const QJsonValue field = object.value(QLatin1String(name));
    if (!field.isDouble()) return false;
    value = field.toDouble();
    return std::isfinite(value) && std::floor(value) == value && value >= minimum && value <= maximum;
}

bool text(const QJsonObject &object, const char *name, int maximum, QString &value)
{
    const QJsonValue field = object.value(QLatin1String(name));
    if (!field.isString()) return false;
    value = field.toString();
    return value.size() <= maximum;
}

QString tr(const char *text)
{
    return QCoreApplication::translate("Bandwidth", text);
}
}

std::optional<Event> parseLine(const QByteArray &line, QString &error)
{
    error.clear();
    if (line.size() > 8192) {
        error = tr("The bandwidth helper returned an oversized record.");
        return std::nullopt;
    }
    QJsonParseError parseError{};
    const QJsonDocument document = QJsonDocument::fromJson(line, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        error = tr("The bandwidth helper returned invalid data.");
        return std::nullopt;
    }
    const QJsonObject object = document.object();
    Event event;
    if (object.size() == 1 && object.value(QLatin1String("ready")).toBool(false))
        return event;
    const QString kind = object.value(QLatin1String("event")).toString();
    if (kind == QLatin1String("warning")) {
        if (object.size() != 2 || !text(object, "message", 256, event.name)) {
            error = tr("The bandwidth helper returned an invalid warning.");
            return std::nullopt;
        }
        event.kind = Event::Warning;
        return event;
    }
    double id = 0;
    if (!integer(object, "id", 1, 2147483647.0, id)) {
        error = tr("The bandwidth helper returned an invalid record identifier.");
        return std::nullopt;
    }
    event.id = static_cast<int>(id);
    if (kind == QLatin1String("remove") && object.size() == 2) {
        event.kind = Event::Remove;
        return event;
    }
    double pid = 0, uid = 0, sent = 0, received = 0;
    const QJsonValue sentRate = object.value(QLatin1String("sentRate"));
    const QJsonValue receivedRate = object.value(QLatin1String("receivedRate"));
    const bool remote = kind == QLatin1String("remote");
    if (remote) {
        QHostAddress address;
        if (object.size() != 7 || !text(object, "address", 46, event.name) ||
            (event.name != QLatin1String("other") &&
             (!address.setAddress(event.name) || address.toString() != event.name))) {
            error = tr("The bandwidth helper returned an invalid remote address record.");
            return std::nullopt;
        }
    } else if (kind != QLatin1String("set") || object.size() != 10 ||
               !text(object, "name", 1024, event.name) || !text(object, "device", 16, event.device) ||
               !integer(object, "pid", 0, 4194304.0, pid) || !integer(object, "uid", 0, 4294967295.0, uid)) {
        error = tr("The bandwidth helper returned an invalid process record.");
        return std::nullopt;
    }
    if (!integer(object, "sent", 0, maximumExactInteger, sent) ||
        !integer(object, "received", 0, maximumExactInteger, received) ||
        !sentRate.isDouble() || !receivedRate.isDouble() ||
        !std::isfinite(sentRate.toDouble()) || !std::isfinite(receivedRate.toDouble()) ||
        sentRate.toDouble() < 0 || receivedRate.toDouble() < 0 ||
        sentRate.toDouble() > 1e13 || receivedRate.toDouble() > 1e13) {
        error = tr("The bandwidth helper returned invalid traffic counters.");
        return std::nullopt;
    }
    event.kind = remote ? Event::Remote : Event::Set;
    event.pid = static_cast<qint64>(pid);
    event.uid = static_cast<quint32>(uid);
    event.sent = static_cast<quint64>(sent);
    event.received = static_cast<quint64>(received);
    event.sentRate = sentRate.toDouble();
    event.receivedRate = receivedRate.toDouble();
    return event;
}

QString Tracker::rowKey(const Event &event)
{
    return event.name + QChar(0) + QString::number(event.pid) + QChar(0) + QString::number(event.uid);
}

QHash<qint64, QHash<QString, Traffic>> Tracker::activeRemoteRates() const
{
    QHash<qint64, QHash<QString, Traffic>> result;
    QHash<qint64, QString> identities;
    QSet<qint64> ambiguous;
    for (const Record &record : records) {
        if (record.pid <= 0 || ambiguous.contains(record.pid))
            continue;
        const auto identity = identities.constFind(record.pid);
        if (identity != identities.cend() && *identity != record.key) {
            result.remove(record.pid);
            ambiguous.insert(record.pid);
            continue;
        }
        identities.insert(record.pid, record.key);
        for (auto it = record.remotes.cbegin(); it != record.remotes.cend(); ++it) {
            if (it.key() == QLatin1String("other"))
                continue;
            Traffic &traffic = result[record.pid][it.key()];
            traffic.sentRate += it->sentRate;
            traffic.receivedRate += it->receivedRate;
        }
    }
    return result;
}

QString Tracker::apply(const Event &event)
{
    if (event.kind == Event::Remove) {
        const QString key = records.value(event.id).key;
        if (key.isEmpty()) return {};
        retire(event.id);
        recompute(key);
        return key;
    }
    if (event.kind == Event::Remote) {
        auto record = records.find(event.id);
        if (record == records.end()) return {};
        record->remotes[event.name] = {event.sent, event.received, event.sentRate, event.receivedRate};
        return recompute(record->key) ? record->key : QString();
    }
    if (event.kind != Event::Set) return {};
    const QString key = rowKey(event);
    auto record = records.find(event.id);
    if (record != records.end() && record->key != key) return {};
    if (record == records.end()) {
        record = records.insert(event.id, Record{});
        record->key = key;
        idsByKey[key].insert(event.id);
    }
    record->name = key.section(QChar(0), 0, 0);
    record->pid = event.pid;
    record->uid = event.uid;
    record->device = event.device;
    record->traffic = {event.sent, event.received, event.sentRate, event.receivedRate};
    return recompute(key) ? key : QString();
}

bool Tracker::recompute(const QString &key)
{
    const QSet<int> ids = idsByKey.value(key);
    auto row = rowsByKey.find(key);
    if (row == rowsByKey.end()) {
        if (ids.isEmpty()) return false;
        if (rowsByKey.size() >= maximumRows) {
            overflow = true;
            return false;
        }
        row = rowsByKey.insert(key, Row{});
        row->key = key;
    }
    const Totals base = retired.value(key);
    Traffic traffic{base.sent, base.received, 0, 0};
    QHash<QString, Traffic> remotes;
    auto addRemote = [&remotes](QString address, const Traffic &value) {
        if (!remotes.contains(address) && remotes.size() >= maximumRemotesPerRow)
            address = QStringLiteral("other");
        Traffic &target = remotes[address];
        target.sent += value.sent;
        target.received += value.received;
        target.sentRate += value.sentRate;
        target.receivedRate += value.receivedRate;
    };
    const QHash<QString, Totals> retiredForKey = retiredRemotes.value(key);
    for (auto it = retiredForKey.cbegin(); it != retiredForKey.cend(); ++it)
        addRemote(it.key(), {it->sent, it->received, 0, 0});
    for (int id : ids) {
        const Record &record = records[id];
        traffic.sent += record.traffic.sent;
        traffic.received += record.traffic.received;
        traffic.sentRate += record.traffic.sentRate;
        traffic.receivedRate += record.traffic.receivedRate;
        row->name = record.name;
        row->pid = record.pid;
        row->uid = record.uid;
        if (!record.device.isEmpty()) row->device = record.device;
        for (auto it = record.remotes.cbegin(); it != record.remotes.cend(); ++it)
            addRemote(it.key(), *it);
    }
    // Remotes seen before a Clear only reappear once they carry new traffic.
    for (auto it = remotes.begin(); it != remotes.end();)
        it = it->sent || it->received || it->sentRate || it->receivedRate ? std::next(it) : remotes.erase(it);
    row->sent = traffic.sent;
    row->received = traffic.received;
    row->sentRate = traffic.sentRate;
    row->receivedRate = traffic.receivedRate;
    row->active = !ids.isEmpty();
    row->remotes = std::move(remotes);
    return true;
}

void Tracker::retire(int id)
{
    const Record record = records.take(id);
    if (record.key.isEmpty()) return;
    QSet<int> &ids = idsByKey[record.key];
    ids.remove(id);
    if (ids.isEmpty()) idsByKey.remove(record.key);
    Totals &base = retired[record.key];
    base.sent += record.traffic.sent;
    base.received += record.traffic.received;
    QHash<QString, Totals> &retiredForKey = retiredRemotes[record.key];
    for (auto it = record.remotes.cbegin(); it != record.remotes.cend(); ++it) {
        retiredForKey[it.key()].sent += it->sent;
        retiredForKey[it.key()].received += it->received;
    }
}

void Tracker::endSession()
{
    const QList<int> ids = records.keys();
    for (int id : ids)
        retire(id);
    const QStringList keys = rowsByKey.keys();
    for (const QString &key : keys)
        recompute(key);
}

void Tracker::clear()
{
    rowsByKey.clear();
    retired.clear();
    retiredRemotes.clear();
    // Live records keep counting in the helper, so start them again from their current totals
    // (unsigned arithmetic wraps back when the helper's counters are added again).
    for (const Record &record : std::as_const(records)) {
        Totals &base = retired[record.key];
        base.sent -= record.traffic.sent;
        base.received -= record.traffic.received;
        for (auto it = record.remotes.cbegin(); it != record.remotes.cend(); ++it) {
            Totals &remote = retiredRemotes[record.key][it.key()];
            remote.sent -= it->sent;
            remote.received -= it->received;
        }
    }
    overflow = false;
}

QVector<Group> groupRows(const QHash<QString, Row> &rows, bool byProgram)
{
    QHash<QString, int> indexByKey;
    QVector<Group> groups;
    for (const Row &row : rows) {
        const QString name = programName(row.name);
        const bool kernel = row.pid == 0;
        // Kernel traffic is never merged with real programs; users are kept separate.
        const QString key = byProgram
            ? (kernel ? QStringLiteral("kernel") : QStringLiteral("program")) + QChar(0) + name +
                  QChar(0) + QString::number(row.uid)
            : QStringLiteral("process") + QChar(0) + row.key;
        auto found = indexByKey.constFind(key);
        if (found == indexByKey.constEnd()) {
            found = indexByKey.insert(key, groups.size());
            Group group;
            group.key = key;
            group.name = name;
            group.uid = row.uid;
            group.kernel = kernel;
            groups.append(group);
        }
        Group &group = groups[*found];
        if (!group.paths.contains(row.name)) group.paths.append(row.name);
        if (!kernel && !group.pids.contains(row.pid)) group.pids.append(row.pid);
        if (!row.device.isEmpty() && !group.devices.contains(row.device)) group.devices.append(row.device);
        group.traffic.sent += row.sent;
        group.traffic.received += row.received;
        group.traffic.sentRate += row.sentRate;
        group.traffic.receivedRate += row.receivedRate;
        group.active = group.active || row.active;
        for (auto it = row.remotes.cbegin(); it != row.remotes.cend(); ++it) {
            Traffic &traffic = group.remotes[it.key()];
            traffic.sent += it->sent;
            traffic.received += it->received;
            traffic.sentRate += it->sentRate;
            traffic.receivedRate += it->receivedRate;
        }
    }
    for (Group &group : groups) {
        std::sort(group.pids.begin(), group.pids.end());
        group.paths.sort();
        group.devices.sort();
    }
    return groups;
}

QString formatBytes(quint64 bytes)
{
    return QLocale().formattedDataSize(static_cast<qint64>(std::min<quint64>(bytes, INT64_MAX)), 1,
                                       QLocale::DataSizeTraditionalFormat);
}

QString formatRate(double bytesPerSecond)
{
    return tr("%1/s").arg(formatBytes(static_cast<quint64>(std::llround(std::max(0.0, bytesPerSecond)))));
}

QString programName(const QString &name)
{
    const qsizetype slash = name.lastIndexOf(QLatin1Char('/'));
    const QString base = slash >= 0 ? name.mid(slash + 1) : name;
    return base.isEmpty() ? name : base;
}
}
