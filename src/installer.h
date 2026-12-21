// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <QString>

class QTemporaryDir;

QString stageInstaller(const QString &source, const QTemporaryDir &directory, QString &error,
                       const QString &name = QStringLiteral("netactview-helper"));
