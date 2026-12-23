// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <QHostAddress>
#include <QStringList>
#include <QUrl>

class QJsonObject;
class QWidget;

namespace registration {
QHostAddress publicAddress(const QString &text);
QStringList answerAddresses(const QString &result);
QUrl registryUrl(const QJsonObject &bootstrap, const QHostAddress &address);
QString registrationText(const QJsonObject &record, bool full);
void showLookup(QWidget *parent, const QHostAddress &address);
}
