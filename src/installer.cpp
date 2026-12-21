// SPDX-License-Identifier: GPL-2.0-or-later
#include "installer.h"

#include <QDir>
#include <QFile>
#include <QTemporaryDir>

QString stageInstaller(const QString &source, const QTemporaryDir &directory, QString &error,
                       const QString &name)
{
    if (!directory.isValid()) {
        error = directory.errorString();
        return {};
    }
    const auto directoryPermissions = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner |
                                      QFile::ExeGroup | QFile::ExeOther;
    if (!QFile::setPermissions(directory.path(), directoryPermissions)) {
        error = QObject::tr("Cannot make the temporary installer directory accessible.");
        return {};
    }
    const QString destination = QDir(directory.path()).filePath(name);
    QFile copy(source);
    if (!copy.copy(destination)) {
        error = copy.errorString();
        return {};
    }
    const auto filePermissions = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner |
                                 QFile::ReadGroup | QFile::ExeGroup | QFile::ReadOther | QFile::ExeOther;
    if (!QFile::setPermissions(destination, filePermissions)) {
        error = QObject::tr("Cannot make the temporary helper executable.");
        return {};
    }
    return destination;
}
