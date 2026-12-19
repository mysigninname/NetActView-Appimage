// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <QObject>
#include <QPalette>
#include <QVariant>

class QDBusVariant;
class QFileSystemWatcher;

class ThemeManager : public QObject
{
    Q_OBJECT
public:
    explicit ThemeManager(QObject *parent = nullptr);
    QString preference() const { return mode; }
    void setPreference(const QString &value);

private slots:
    void settingChanged(const QString &group, const QString &key, const QDBusVariant &value);
    void refresh();

private:
    void apply();
    QString mode;
    QPalette originalPalette;
    int portalScheme = 0;
    QFileSystemWatcher *watcher;
};
