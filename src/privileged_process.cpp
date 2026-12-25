// SPDX-License-Identifier: GPL-2.0-or-later
#include "privileged_process.h"

#include <QCoreApplication>
#include <QEventLoop>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>
#include <QTimer>
#include <QVariant>
#include <QVector>
#include <algorithm>

#ifndef NETACTVIEW_DNS_CAPTURE_PATH
#define NETACTVIEW_DNS_CAPTURE_PATH "/usr/local/libexec/netactview-dns-history"
#endif

namespace {
struct Broker {
    QProcess *process = nullptr;
    QVector<QPointer<PrivilegedProcess>> channels;
    QByteArray output;
    QByteArray error;
    int nextId = 1;
    bool ready = false;
    bool stopping = false;
};

Broker &broker()
{
    static Broker instance;
    return instance;
}

void sendCommand(const QByteArray &command)
{
    auto &state = broker();
    if (state.process && state.process->state() == QProcess::Running)
        state.process->write(command + '\n');
}

void removeChannel(PrivilegedProcess *channel)
{
    auto &state = broker();
    state.channels.removeAll(channel);
}

void failChannels(const QString &message)
{
    auto &state = broker();
    const auto channels = state.channels;
    state.channels.clear();
    for (auto channel : channels) {
        if (!channel) continue;
        channel->acceptFailure(message);
        if (channel) channel->acceptExit(1);
    }
}

void routeBrokerOutput()
{
    auto &state = broker();
    state.output += state.process->readAllStandardOutput();
    if (state.output.size() > 4 * 1024 * 1024) {
        state.process->kill();
        failChannels(QObject::tr("Privileged session returned too much data."));
        return;
    }
    qsizetype offset = 0;
    qsizetype newline = -1;
    while ((newline = state.output.indexOf('\n', offset)) >= 0) {
        const QByteArray line = state.output.mid(offset, newline - offset);
        offset = newline + 1;
        const auto document = QJsonDocument::fromJson(line);
        if (!document.isObject()) {
            state.process->kill();
            failChannels(QObject::tr("Invalid privileged-session response."));
            return;
        }
        const QJsonObject object = document.object();
        if (object.value(QStringLiteral("event")).toString() == QLatin1String("ready")) {
            state.ready = true;
            const auto channels = state.channels;
            for (auto channel : channels) {
                if (!channel || channel->channelState != QProcess::Starting) continue;
                if (channel->controlMode) {
                    channel->channelRunning = true;
                    channel->channelState = QProcess::Running;
                    emit channel->stateChanged(QProcess::Running);
                    emit channel->sessionReady();
                    continue;
                }
                channel->startBrokerChannel({});
            }
            continue;
        }
        const QString event = object.value(QStringLiteral("event")).toString();
        if (event == QLatin1String("installed")) {
            const auto channels = state.channels;
            for (auto channel : channels)
                if (channel && channel->controlMode) emit channel->sessionReady();
            continue;
        }
        if (event == QLatin1String("install-error")) {
            const QString message = object.value(QStringLiteral("message")).toString();
            const auto channels = state.channels;
            for (auto channel : channels)
                if (channel && channel->controlMode) channel->acceptFailure(message);
            continue;
        }
        const int id = object.value(QStringLiteral("id")).toInt(-1);
        if (id < 1 || id > 1000000 || !object.value(QStringLiteral("id")).isDouble()) {
            state.process->kill();
            failChannels(QObject::tr("Invalid privileged-session response ID."));
            continue;
        }
        QPointer<PrivilegedProcess> channel;
        for (auto candidate : std::as_const(state.channels))
            if (candidate && candidate->channelId == id) { channel = candidate; break; }
        if (!channel) continue;
        if (event == QLatin1String("started")) {
            channel->channelRunning = true;
            channel->channelState = QProcess::Running;
            emit channel->stateChanged(QProcess::Running);
            emit channel->started();
        } else if (event == QLatin1String("error")) {
            channel->acceptFailure(object.value(QStringLiteral("message")).toString());
            if (channel) channel->acceptExit(1);
        } else if (event == QLatin1String("exit")) {
            channel->acceptExit(object.value(QStringLiteral("code")).toInt(1));
        } else {
            const QString stream = object.value(QStringLiteral("stream")).toString();
            const QByteArray data = QByteArray::fromBase64(object.value(QStringLiteral("data")).toString().toLatin1());
            if (stream == QLatin1String("stdout"))
                channel->acceptOutput(data, false);
            else if (stream == QLatin1String("stderr"))
                channel->acceptOutput(data, true);
            else {
                channel->acceptFailure(QObject::tr("Unknown privileged-session stream."));
                if (channel) channel->acceptExit(1);
            }
        }
    }
    if (offset)
        state.output.remove(0, offset);
}

void ensureBroker(const QString &launcher)
{
    auto &state = broker();
    if (state.process && state.process->state() != QProcess::NotRunning)
        return;
    state.process = new QProcess(QCoreApplication::instance());
    state.ready = false;
    state.stopping = false;
    state.output.clear();
    state.error.clear();
    QObject::connect(state.process, &QProcess::readyReadStandardOutput, routeBrokerOutput);
    QObject::connect(state.process, &QProcess::readyReadStandardError, [] {
        auto &current = broker();
        current.error = (current.error + current.process->readAllStandardError()).right(2048);
    });
    QObject::connect(state.process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
                     [](int code, QProcess::ExitStatus) {
        auto &current = broker();
        current.process->deleteLater();
        current.process = nullptr;
        current.ready = false;
        if (!current.stopping) {
            const QString error = QString::fromLocal8Bit(current.error).trimmed();
            failChannels(error.isEmpty() ? QObject::tr("Authorization was cancelled or the privileged session stopped.")
                                         : error);
            return;
        }
        const auto channels = current.channels;
        current.channels.clear();
        for (auto channel : channels)
            if (channel) channel->acceptExit(code);
    });
    QObject::connect(state.process, &QProcess::errorOccurred, [launcher](QProcess::ProcessError error) {
        auto &current = broker();
        if (error == QProcess::FailedToStart) {
            current.process->deleteLater();
            current.process = nullptr;
            current.ready = false;
            if (!current.stopping)
                failChannels(QObject::tr("Could not start the privileged session for %1.").arg(launcher));
        }
    });
    state.process->start(QStringLiteral("/usr/bin/pkexec"), {launcher, QStringLiteral("--session")});
}
}

PrivilegedProcess::PrivilegedProcess(QObject *parent) : QProcess(parent)
{
    connect(this, &QProcess::readyReadStandardOutput, this,
            [this] { emit PrivilegedProcess::readyReadStandardOutput(); });
    connect(this, &QProcess::readyReadStandardError, this,
            [this] { emit PrivilegedProcess::readyReadStandardError(); });
    connect(this, &QProcess::stateChanged, this,
            [this](QProcess::ProcessState value) { emit PrivilegedProcess::stateChanged(value); });
    connect(this, &QProcess::started, this, [this] { emit PrivilegedProcess::started(); });
    connect(this, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this](int code, QProcess::ExitStatus status) { emit PrivilegedProcess::finished(code, status); });
    connect(this, &QProcess::errorOccurred, this,
            [this](QProcess::ProcessError error) { emit PrivilegedProcess::errorOccurred(error); });
}

PrivilegedProcess::~PrivilegedProcess()
{
    removeChannel(this);
    if (brokerMode && channelId && !controlMode)
        sendCommand("kill\t" + QByteArray::number(channelId));
}

void PrivilegedProcess::start(const QString &program, const QStringList &arguments, QIODevice::OpenMode mode)
{
    if (program != QLatin1String("/usr/bin/pkexec") || arguments.isEmpty()) {
        brokerMode = false;
        QProcess::start(program, arguments, mode);
        return;
    }
    QStringList request = arguments;
    for (const QString &field : request) {
        if (field.contains('\t') || field.contains('\n') || field.contains(QChar::Null)) {
            brokerMode = true;
            acceptFailure(tr("Invalid privileged helper argument."));
            return;
        }
    }
    if (request.first() == QLatin1String(NETACTVIEW_DNS_CAPTURE_PATH) &&
        request.size() == 2 && request.at(1) == QLatin1String("--session")) {
        startSession(request.first());
        return;
    }
    const QString target = request.takeFirst();
    QString kind;
    if (target == QLatin1String(NETACTVIEW_HELPER_PATH)) kind = QStringLiteral("connections");
    else if (target == QLatin1String(NETACTVIEW_ACTIVITY_PATH))
        kind = request.value(0) == QLatin1String("--investigate") ? QStringLiteral("investigate")
                                                                  : QStringLiteral("activity");
    else if (target == QLatin1String(NETACTVIEW_BANDWIDTH_PATH)) kind = QStringLiteral("bandwidth");
    else if (target == QLatin1String(NETACTVIEW_DNS_CAPTURE_PATH)) kind = QStringLiteral("dns");
    else {
        brokerMode = false;
        QProcess::start(program, arguments, mode);
        return;
    }
    QStringList fields{QStringLiteral("start"), QString::number(channelId), kind};
    fields.append(request);
    brokerMode = true;
    controlMode = false;
    channelRunning = false;
    channelState = QProcess::Starting;
    channelOutput.clear();
    channelError.clear();
    channelErrorText.clear();
    setProperty("brokerRequest", fields);
    auto &state = broker();
    if (!state.channels.contains(this))
        state.channels.push_back(this);
    emit stateChanged(QProcess::Starting);
    ensureBroker(QString::fromUtf8(NETACTVIEW_DNS_CAPTURE_PATH));
    if (state.ready)
        startBrokerChannel({});
}

void PrivilegedProcess::startSession(const QString &launcher)
{
    brokerMode = true;
    controlMode = true;
    channelRunning = false;
    channelState = QProcess::Starting;
    channelOutput.clear();
    channelError.clear();
    channelErrorText.clear();
    auto &state = broker();
    if (!state.channels.contains(this))
        state.channels.push_back(this);
    emit stateChanged(QProcess::Starting);
    ensureBroker(launcher);
    if (state.ready) {
        channelRunning = true;
        channelState = QProcess::Running;
        emit stateChanged(QProcess::Running);
        sendCommand("install");
    }
}

void PrivilegedProcess::shutdownSession()
{
    auto &state = broker();
    if (!state.process || state.process->state() == QProcess::NotRunning)
        return;
    state.stopping = true;
    state.process->write("stop\n");
    state.process->closeWriteChannel();
    if (!state.process->waitForFinished(2500) && state.process) {
        state.process->kill();
        state.process->waitForFinished(1000);
    }
    state.ready = false;
}

void PrivilegedProcess::startBrokerChannel(const QStringList &arguments)
{
    Q_UNUSED(arguments);
    if (controlMode) return;
    const QStringList original = property("brokerRequest").toStringList();
    if (original.isEmpty()) return;
    QStringList fields = original;
    channelId = broker().nextId++;
    fields[1] = QString::number(channelId);
    QByteArray line;
    for (const QString &field : fields) {
        if (!line.isEmpty()) line += '\t';
        line += field.toUtf8();
    }
    setProperty("brokerRequest", QStringList());
    sendCommand(line);
}

void PrivilegedProcess::acceptOutput(const QByteArray &data, bool standardError)
{
    if (standardError) {
        channelError += data;
        emit readyReadStandardError();
    } else {
        channelOutput += data;
        emit readyReadStandardOutput();
    }
}

void PrivilegedProcess::acceptExit(int code)
{
    if (!brokerMode) return;
    channelRunning = false;
    channelState = QProcess::NotRunning;
    channelId = 0;
    setProperty("brokerRequest", QStringList());
    removeChannel(this);
    emit stateChanged(QProcess::NotRunning);
    emit finished(code, QProcess::NormalExit);
}

void PrivilegedProcess::acceptFailure(const QString &message)
{
    channelErrorText = message;
    if (channelRunning) {
        channelError += message.toUtf8() + '\n';
        emit readyReadStandardError();
    } else {
        channelState = QProcess::NotRunning;
        emit errorOccurred(QProcess::FailedToStart);
    }
    emit sessionError(message);
}

QByteArray PrivilegedProcess::readAllStandardOutput()
{
    if (!brokerMode) return QProcess::readAllStandardOutput();
    const QByteArray result = channelOutput;
    channelOutput.clear();
    return result;
}

QByteArray PrivilegedProcess::readAllStandardError()
{
    if (!brokerMode) return QProcess::readAllStandardError();
    const QByteArray result = channelError;
    channelError.clear();
    return result;
}

qint64 PrivilegedProcess::write(const QByteArray &data)
{
    if (!brokerMode) return QProcess::write(data);
    if (!channelRunning || controlMode) return -1;
    sendCommand("write\t" + QByteArray::number(channelId) + "\t" + data.toBase64());
    return data.size();
}

void PrivilegedProcess::closeWriteChannel()
{
    if (!brokerMode) {
        QProcess::closeWriteChannel();
        return;
    }
    if (channelState == QProcess::Starting && !controlMode) {
        kill();
        return;
    }
    if (channelRunning && !controlMode)
        sendCommand("close\t" + QByteArray::number(channelId));
}

void PrivilegedProcess::kill()
{
    if (!brokerMode) {
        QProcess::kill();
        return;
    }
    if (channelId && !controlMode)
        sendCommand("kill\t" + QByteArray::number(channelId));
    if (channelState == QProcess::Starting && !controlMode)
        acceptExit(1);
}

void PrivilegedProcess::terminate()
{
    kill();
}

bool PrivilegedProcess::waitForFinished(int msecs)
{
    if (!brokerMode) return QProcess::waitForFinished(msecs);
    if (!channelRunning) return true;
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    connect(this, &PrivilegedProcess::finished, &loop, &QEventLoop::quit);
    connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    timeout.start(msecs < 0 ? 30000 : msecs);
    loop.exec();
    return !channelRunning;
}

QProcess::ProcessState PrivilegedProcess::state() const
{
    return brokerMode ? channelState : QProcess::state();
}

QString PrivilegedProcess::errorString() const
{
    return brokerMode && !channelErrorText.isEmpty() ? channelErrorText : QProcess::errorString();
}
