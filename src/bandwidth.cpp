// SPDX-License-Identifier: GPL-2.0-or-later
#include "bandwidth.h"

#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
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
    if (kind != QLatin1String("set") || object.size() != 10 ||
        !text(object, "name", 1024, event.name) || !text(object, "device", 16, event.device) ||
        !integer(object, "pid", 0, 4194304.0, pid) || !integer(object, "uid", 0, 4294967295.0, uid) ||
        !integer(object, "sent", 0, maximumExactInteger, sent) ||
        !integer(object, "received", 0, maximumExactInteger, received) ||
        !sentRate.isDouble() || !receivedRate.isDouble() ||
        !std::isfinite(sentRate.toDouble()) || !std::isfinite(receivedRate.toDouble()) ||
        sentRate.toDouble() < 0 || receivedRate.toDouble() < 0 ||
        sentRate.toDouble() > 1e13 || receivedRate.toDouble() > 1e13) {
        error = tr("The bandwidth helper returned an invalid process record.");
        return std::nullopt;
    }
    event.kind = Event::Set;
    event.pid = static_cast<qint64>(pid);
    event.uid = static_cast<quint32>(uid);
    event.sent = static_cast<quint64>(sent);
    event.received = static_cast<quint64>(received);
    event.sentRate = sentRate.toDouble();
    event.receivedRate = receivedRate.toDouble();
    return event;
}

QString Tracker::apply(const Event &event)
{
    if (event.kind == Event::Remove) {
        const QString key = keysById.value(event.id);
        if (key.isEmpty()) return {};
        retire(event.id);
        if (rowsByKey.contains(key)) {
            Row &row = rowsByKey[key];
            row.sentRate = row.receivedRate = 0;
            row.active = false;
        }
        return key;
    }
    if (event.kind != Event::Set) return {};
    const QString key = event.name + QChar(0) + QString::number(event.pid) + QChar(0) +
                        QString::number(event.uid);
    const auto existing = keysById.constFind(event.id);
    if (existing != keysById.constEnd() && *existing != key) return {};
    if (!rowsByKey.contains(key) && rowsByKey.size() >= maximumRows) {
        overflow = true;
        return {};
    }
    const int previous = activeIdByKey.value(key);
    if (previous && previous != event.id)
        retire(previous);
    keysById.insert(event.id, key);
    activeIdByKey.insert(key, event.id);
    lastById.insert(event.id, {event.sent, event.received});
    const Totals base = retired.value(key);
    Row &row = rowsByKey[key];
    row.key = key;
    row.name = event.name;
    row.pid = event.pid;
    row.uid = event.uid;
    row.device = event.device;
    row.sent = base.sent + event.sent;
    row.received = base.received + event.received;
    row.sentRate = event.sentRate;
    row.receivedRate = event.receivedRate;
    row.active = true;
    return key;
}

void Tracker::retire(int id)
{
    const QString key = keysById.take(id);
    const Totals last = lastById.take(id);
    if (activeIdByKey.value(key) == id)
        activeIdByKey.remove(key);
    Totals &base = retired[key];
    base.sent += last.sent;
    base.received += last.received;
}

void Tracker::endSession()
{
    const QList<int> ids = keysById.keys();
    for (int id : ids)
        retire(id);
    for (Row &row : rowsByKey) {
        row.sentRate = row.receivedRate = 0;
        row.active = false;
    }
}

void Tracker::clear()
{
    rowsByKey.clear();
    retired.clear();
    // Active records keep counting in the helper, so restart them from their current totals.
    for (auto it = lastById.begin(); it != lastById.end(); ++it) {
        Totals &base = retired[keysById.value(it.key())];
        base.sent -= it->sent;
        base.received -= it->received;
    }
    overflow = false;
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
