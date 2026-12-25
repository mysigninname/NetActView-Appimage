// SPDX-License-Identifier: GPL-2.0-or-later
#include "mainwindow.h"

#include <QApplication>
#include <QDir>
#include <QFile>
#include <QIcon>
#include <QMessageBox>
#include <QSslSocket>
#include <QTranslator>
#include <clocale>
#include <cstdio>
#include <cstring>
#include <libintl.h>
#include <unistd.h>

class LegacyTranslator : public QTranslator
{
public:
    QString translate(const char *, const char *source, const char *, int) const override
    {
        const char *translated = dgettext("netactview", source);
        return std::strcmp(translated, source) == 0 ? QString() : QString::fromUtf8(translated);
    }
    bool isEmpty() const override { return false; }
};

int main(int argc, char **argv)
{
    if (argc == 2 && std::strcmp(argv[1], "--version") == 0) {
        std::printf("Net Activity Viewer %s\n", NETACTVIEW_VERSION);
        return 0;
    }
    if (argc == 2 && std::strcmp(argv[1], "--check-tls") == 0) {
        QCoreApplication app(argc, argv);
        if (!QSslSocket::supportsSsl()) {
            std::fputs("Qt could not initialize its TLS backend.\n", stderr);
            return 1;
        }
        std::printf("TLS available (%s)\n", qPrintable(QSslSocket::sslLibraryVersionString()));
        return 0;
    }
    std::setlocale(LC_ALL, "");
    QApplication app(argc, argv);
    app.setWindowIcon(QIcon(QStringLiteral(":/icons/netactview-qt.png")));
    app.setApplicationName("Net Activity Viewer");
    app.setApplicationVersion(QStringLiteral(NETACTVIEW_VERSION));
    app.setOrganizationName("NetactView");
    const QByteArray sharunDir = qgetenv("SHARUN_DIR");
    const QString buildLocale = QDir(QCoreApplication::applicationDirPath()).filePath("locale");
    const QString localeDir = !sharunDir.isEmpty()
                                  ? QDir(QString::fromLocal8Bit(sharunDir)).filePath("share/locale")
                                  : QDir(buildLocale).exists() ? buildLocale : QString::fromUtf8(NETACTVIEW_LOCALE_DIR);
    const QByteArray encodedLocaleDir = QFile::encodeName(localeDir);
    bindtextdomain("netactview", encodedLocaleDir.constData());
    bind_textdomain_codeset("netactview", "UTF-8");
    LegacyTranslator translator;
    app.installTranslator(&translator);
    if (geteuid() == 0) {
        QMessageBox::critical(nullptr, QObject::tr("Unsafe privileges"),
                              QObject::tr("Do not run the graphical application as root."));
        return 1;
    }

    MainWindow window;
    window.show();
    return app.exec();
}
