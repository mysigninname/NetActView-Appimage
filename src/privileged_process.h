// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <QProcess>

class PrivilegedProcess : public QProcess
{
    Q_OBJECT
public:
    explicit PrivilegedProcess(QObject *parent = nullptr);
    ~PrivilegedProcess() override;
    void start(const QString &program, const QStringList &arguments = {},
               QIODevice::OpenMode mode = ReadWrite);
    void startSession(const QString &launcher);
    static void shutdownSession();
    QByteArray readAllStandardOutput();
    QByteArray readAllStandardError();
    qint64 write(const QByteArray &data);
    void closeWriteChannel();
    void kill();
    void terminate();
    bool waitForFinished(int msecs = 30000);
    QProcess::ProcessState state() const;
    QString errorString() const;

signals:
    void sessionReady();
    void sessionError(const QString &message);
    void readyReadStandardOutput();
    void readyReadStandardError();
    void stateChanged(QProcess::ProcessState state);
    void started();
    void finished(int exitCode, QProcess::ExitStatus exitStatus);
    void errorOccurred(QProcess::ProcessError error);

public:
    void startBrokerChannel(const QStringList &arguments);
    void acceptOutput(const QByteArray &data, bool standardError);
    void acceptExit(int code);
    void acceptFailure(const QString &message);
    int channelId = 0;
    bool brokerMode = false;
    bool controlMode = false;
    bool channelRunning = false;
    QProcess::ProcessState channelState = QProcess::NotRunning;
    QByteArray channelOutput;
    QByteArray channelError;
    QString channelErrorText;
};
