// SPDX-License-Identifier: GPL-2.0-or-later
#include "theme.h"

#include <QApplication>
#include <QDBusConnection>
#include <QDBusInterface>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusVariant>
#include <QDir>
#include <QFileSystemWatcher>
#include <QSettings>
#include <QStandardPaths>

ThemeManager::ThemeManager(QObject *parent)
    : QObject(parent), originalPalette(qApp->palette()), watcher(new QFileSystemWatcher(this))
{
    qRegisterMetaType<QDBusVariant>();
    mode = QSettings().value(QStringLiteral("view/theme"), QStringLiteral("system")).toString();
    if (mode != "system" && mode != "dark" && mode != "light")
        mode = QStringLiteral("system");
    const QString config = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
    if (QDir(config).exists())
        watcher->addPath(config);
    const QString kde = QDir(config).filePath("kdeglobals");
    if (QFile::exists(kde))
        watcher->addPath(kde);
    connect(watcher, &QFileSystemWatcher::fileChanged, this, &ThemeManager::refresh);
    connect(watcher, &QFileSystemWatcher::directoryChanged, this, &ThemeManager::refresh);
    QDBusConnection::sessionBus().connect(QStringLiteral("org.freedesktop.portal.Desktop"),
        QStringLiteral("/org/freedesktop/portal/desktop"), QStringLiteral("org.freedesktop.portal.Settings"),
        QStringLiteral("SettingChanged"), this,
        SLOT(settingChanged(QString,QString,QDBusVariant)));
    auto *portal = new QDBusInterface(QStringLiteral("org.freedesktop.portal.Desktop"),
        QStringLiteral("/org/freedesktop/portal/desktop"), QStringLiteral("org.freedesktop.portal.Settings"),
        QDBusConnection::sessionBus(), this);
    auto *reply = new QDBusPendingCallWatcher(portal->asyncCall(QStringLiteral("Read"),
        QStringLiteral("org.freedesktop.appearance"), QStringLiteral("color-scheme")), this);
    connect(reply, &QDBusPendingCallWatcher::finished, this, [this, portal](QDBusPendingCallWatcher *call) {
        QDBusPendingReply<QDBusVariant> response = *call;
        if (!response.isError()) {
            QVariant value = response.value().variant();
            if (value.canConvert<QDBusVariant>())
                value = value.value<QDBusVariant>().variant();
            bool ok = false;
            const int scheme = value.toInt(&ok);
            if (ok && scheme >= 0 && scheme <= 2) {
                portalScheme = scheme;
                apply();
            }
        }
        portal->deleteLater();
        call->deleteLater();
    });
    apply();
}

void ThemeManager::setPreference(const QString &value)
{
    if (value != "system" && value != "dark" && value != "light")
        return;
    mode = value;
    QSettings settings;
    settings.setValue(QStringLiteral("view/theme"), mode);
    settings.sync();
    if (settings.status() != QSettings::NoError)
        qWarning("Could not save theme setting");
    apply();
}

void ThemeManager::settingChanged(const QString &group, const QString &key, const QDBusVariant &value)
{
    if (group == "org.freedesktop.appearance" && key == "color-scheme") {
        bool ok = false;
        const int scheme = value.variant().toInt(&ok);
        if (ok && scheme >= 0 && scheme <= 2) {
            portalScheme = scheme;
            apply();
        }
    }
}

void ThemeManager::refresh()
{
    const QString kde = QDir(QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation))
                            .filePath("kdeglobals");
    if (QFile::exists(kde) && !watcher->files().contains(kde))
        watcher->addPath(kde);
    apply();
}

void ThemeManager::apply()
{
    bool dark = mode == "dark";
    if (mode == "system") {
        if (portalScheme != 0) {
            dark = portalScheme == 1;
        } else {
            const QString kde = QDir(QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation))
                                    .filePath("kdeglobals");
            QSettings settings(kde, QSettings::IniFormat);
            const QVariant color = settings.value(QStringLiteral("Colors:Window/BackgroundNormal"));
            const QStringList rgb = color.metaType().id() == QMetaType::QStringList
                                        ? color.toStringList() : color.toString().split(',');
            if (rgb.size() == 3) {
                bool rOk, gOk, bOk;
                const int r = rgb[0].toInt(&rOk), g = rgb[1].toInt(&gOk), b = rgb[2].toInt(&bOk);
                dark = rOk && gOk && bOk && r >= 0 && r <= 255 && g >= 0 && g <= 255 &&
                       b >= 0 && b <= 255 && QColor(r, g, b).lightness() < 128;
            } else {
                dark = originalPalette.color(QPalette::Window).lightness() < 128;
            }
        }
    }
    QPalette palette;
    const QColor window(dark ? "#161b22" : "#f6f8fa");
    const QColor base(dark ? "#0d1117" : "#ffffff");
    const QColor text(dark ? "#e6edf3" : "#1f2328");
    const QColor disabled(dark ? "#7d8590" : "#8c959f");
    const QColor button(dark ? "#21262d" : "#f6f8fa");
    const QColor border(dark ? "#30363d" : "#d1d9e0");
    const QColor accent(dark ? "#1f6feb" : "#0969da");
    palette.setColor(QPalette::Window, window);
    palette.setColor(QPalette::WindowText, text);
    palette.setColor(QPalette::Base, base);
    palette.setColor(QPalette::AlternateBase, window);
    palette.setColor(QPalette::ToolTipBase, window);
    palette.setColor(QPalette::ToolTipText, text);
    palette.setColor(QPalette::Text, text);
    palette.setColor(QPalette::Button, button);
    palette.setColor(QPalette::ButtonText, text);
    palette.setColor(QPalette::BrightText, QColor(dark ? "#ff7b72" : "#cf222e"));
    palette.setColor(QPalette::Highlight, accent);
    palette.setColor(QPalette::HighlightedText, Qt::white);
    palette.setColor(QPalette::Link, QColor(dark ? "#58a6ff" : "#0969da"));
    palette.setColor(QPalette::LinkVisited, QColor(dark ? "#bc8cff" : "#8250df"));
    palette.setColor(QPalette::PlaceholderText, QColor(dark ? "#9198a1" : "#59636e"));
    palette.setColor(QPalette::Light, border);
    palette.setColor(QPalette::Midlight, button);
    palette.setColor(QPalette::Mid, border);
    palette.setColor(QPalette::Dark, QColor(dark ? "#010409" : "#8c959f"));
    palette.setColor(QPalette::Shadow, QColor(dark ? "#010409" : "#8c959f"));
    for (QPalette::ColorRole role : {QPalette::WindowText, QPalette::Text, QPalette::ButtonText})
        palette.setColor(QPalette::Disabled, role, disabled);
    palette.setColor(QPalette::Disabled, QPalette::Highlight, border);
    palette.setColor(QPalette::Disabled, QPalette::HighlightedText, disabled);
    qApp->setPalette(palette);
}
