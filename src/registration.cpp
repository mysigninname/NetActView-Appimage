// SPDX-License-Identifier: GPL-2.0-or-later
#include "registration.h"

#include <QClipboard>
#include <QDialog>
#include <QDialogButtonBox>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTabWidget>
#include <QTextCursor>
#include <QTimer>
#include <QVBoxLayout>
#include <functional>

namespace registration {
QHostAddress publicAddress(const QString &text)
{
    QHostAddress address(text);
    bool ipv4 = false;
    const auto number = address.toIPv4Address(&ipv4);
    if (ipv4) {
        address = QHostAddress(number);
        for (const char *range : {"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
                                  "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
                                  "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
                                  "203.0.113.0/24", "224.0.0.0/3"}) {
            if (address.isInSubnet(QHostAddress::parseSubnet(QLatin1String(range))))
                return {};
        }
        return address;
    }
    if (address.scopeId().isEmpty() && address.isInSubnet(QHostAddress(QStringLiteral("2000::")), 3)
        && !address.isInSubnet(QHostAddress(QStringLiteral("2001:db8::")), 32)
        && !address.isInSubnet(QHostAddress(QStringLiteral("3fff::")), 20))
        return address;
    return {};
}

QStringList answerAddresses(const QString &result)
{
    QStringList addresses;
    for (QString answer : result.split(QStringLiteral(", "))) {
        if (answer.endsWith(QStringLiteral(" (truncated)")))
            answer.chop(12);
        const int offset = answer.startsWith(QStringLiteral("A: ")) ? 3 :
                           answer.startsWith(QStringLiteral("AAAA: ")) ? 6 : 0;
        if (!offset)
            continue;
        const auto address = publicAddress(answer.mid(offset));
        if (!address.isNull() && !addresses.contains(address.toString()))
            addresses << address.toString();
    }
    return addresses;
}

QUrl registryUrl(const QJsonObject &bootstrap, const QHostAddress &address)
{
    QUrl best;
    int longest = -1;
    for (const auto &item : bootstrap.value("services").toArray()) {
        const auto service = item.toArray();
        if (service.size() != 2)
            continue;
        for (const auto &prefix : service.at(0).toArray()) {
            const auto subnet = QHostAddress::parseSubnet(prefix.toString());
            if (subnet.first.protocol() != address.protocol() || subnet.second <= longest
                || !address.isInSubnet(subnet))
                continue;
            for (const auto &endpoint : service.at(1).toArray()) {
                QUrl url(endpoint.toString(), QUrl::StrictMode);
                if (!url.isValid() || url.scheme() != QLatin1String("https") || url.host().isEmpty()
                    || !url.userInfo().isEmpty() || url.hasQuery() || url.hasFragment())
                    continue;
                QString path = url.path();
                if (!path.endsWith(QLatin1Char('/')))
                    path += QLatin1Char('/');
                url.setPath(path + QStringLiteral("ip/") + address.toString());
                best = url;
                longest = subnet.second;
                break;
            }
        }
    }
    return best;
}

namespace {
void field(QStringList &lines, const QString &label, const QString &value)
{
    if (!value.isEmpty())
        lines << QStringLiteral("%1: %2").arg(label, value);
}

QString cardField(const QJsonObject &entity, const QString &name)
{
    const auto card = entity.value("vcardArray").toArray();
    if (card.size() != 2)
        return {};
    QStringList values;
    for (const auto &item : card.at(1).toArray()) {
        const auto entry = item.toArray();
        if (entry.size() < 4 || entry.at(0).toString() != name)
            continue;
        const auto value = entry.at(3);
        if (value.isString())
            values << value.toString();
        else
            for (const auto &part : value.toArray())
                if (part.isString() && !part.toString().isEmpty())
                    values << part.toString();
    }
    return values.join(QStringLiteral(", "));
}

void contacts(QStringList &lines, const QJsonArray &entities, bool full, int depth = 0)
{
    if (depth == 8)
        return;
    for (const auto &item : entities) {
        const auto entity = item.toObject();
        QStringList roles;
        for (const auto &role : entity.value("roles").toArray())
            roles << role.toString();
        QString name = cardField(entity, QStringLiteral("fn"));
        if (name.isEmpty())
            name = entity.value("handle").toString();
        if (full) {
            field(lines, QObject::tr("Contact (%1)").arg(roles.join(QStringLiteral(", "))), name);
            field(lines, QObject::tr("Email"), cardField(entity, QStringLiteral("email")));
            field(lines, QObject::tr("Phone"), cardField(entity, QStringLiteral("tel")));
            field(lines, QObject::tr("Postal address"), cardField(entity, QStringLiteral("adr")));
        } else {
            if (roles.contains(QStringLiteral("registrant")))
                field(lines, QObject::tr("Registered to"), name);
            if (roles.contains(QStringLiteral("abuse"))) {
                const auto email = cardField(entity, QStringLiteral("email"));
                field(lines, QObject::tr("Abuse contact"), email.isEmpty() ? name : email);
            }
        }
        contacts(lines, entity.value("entities").toArray(), full, depth + 1);
    }
}

using Response = std::function<void(const QJsonObject &, const QString &)>;

void requestJson(QNetworkAccessManager *manager, const QUrl &url, Response callback)
{
    QNetworkRequest request(url);
    request.setRawHeader("Accept", "application/rdap+json, application/json");
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);
    request.setMaximumRedirectsAllowed(4);
    auto *reply = manager->get(request);
    constexpr qint64 limit = 2 * 1024 * 1024;
    reply->setReadBufferSize(limit + 1);
    QObject::connect(reply, &QNetworkReply::readyRead, reply, [reply] {
        if (reply->bytesAvailable() > limit) {
            reply->setProperty("tooLarge", true);
            reply->abort();
        }
    });
    QTimer::singleShot(15000, reply, [reply] {
        if (reply->isRunning()) {
            reply->setProperty("timedOut", true);
            reply->abort();
        }
    });
    QObject::connect(reply, &QNetworkReply::finished, manager, [reply, callback] {
        reply->deleteLater();
        if (reply->property("tooLarge").toBool() || reply->bytesAvailable() > limit)
            return callback({}, QObject::tr("The response exceeded the size limit."));
        if (reply->property("timedOut").toBool())
            return callback({}, QObject::tr("The request timed out."));
        if (reply->error() != QNetworkReply::NoError)
            return callback({}, reply->errorString());
        const auto document = QJsonDocument::fromJson(reply->readAll());
        if (!document.isObject())
            return callback({}, QObject::tr("The server did not return a valid JSON record."));
        callback(document.object(), {});
    });
}
}

QString registrationText(const QJsonObject &record, bool full)
{
    QStringList lines;
    field(lines, QObject::tr("Network"), record.value("name").toString());
    const auto start = record.value("startAddress").toString();
    const auto end = record.value("endAddress").toString();
    if (!start.isEmpty() && !end.isEmpty())
        field(lines, QObject::tr("Address range"), start + QStringLiteral(" - ") + end);
    QStringList prefixes;
    for (const auto &item : record.value("cidr0_cidrs").toArray()) {
        const auto entry = item.toObject();
        auto prefix = entry.value("v4prefix").toString();
        if (prefix.isEmpty())
            prefix = entry.value("v6prefix").toString();
        if (!prefix.isEmpty() && entry.value("length").isDouble())
            prefixes << prefix + QLatin1Char('/') + QString::number(entry.value("length").toInt());
    }
    field(lines, QObject::tr("CIDR"), prefixes.join(QStringLiteral(", ")));
    contacts(lines, record.value("entities").toArray(), full);
    if (full) {
        field(lines, QObject::tr("Network handle"), record.value("handle").toString());
        field(lines, QObject::tr("Parent handle"), record.value("parentHandle").toString());
        field(lines, QObject::tr("Allocation type"), record.value("type").toString());
        field(lines, QObject::tr("Country"), record.value("country").toString());
        for (const auto &item : record.value("events").toArray()) {
            const auto event = item.toObject();
            field(lines, event.value("eventAction").toString(), event.value("eventDate").toString());
        }
        for (const char *section : {"remarks", "notices"}) {
            for (const auto &item : record.value(QLatin1String(section)).toArray()) {
                const auto notice = item.toObject();
                lines << QString() << notice.value("title").toString();
                for (const auto &line : notice.value("description").toArray())
                    lines << line.toString();
                for (const auto &link : notice.value("links").toArray())
                    lines << link.toObject().value("href").toString();
            }
        }
    }
    return lines.join(QLatin1Char('\n'));
}

void showLookup(QWidget *parent, const QHostAddress &address)
{
    auto *dialog = new QDialog(parent);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(QObject::tr("WHOIS lookup: %1").arg(address.toString()));
    dialog->resize(640, 450);
    auto *layout = new QVBoxLayout(dialog);
    auto *status = new QLabel(QObject::tr("Finding the registration service..."), dialog);
    status->setTextFormat(Qt::PlainText);
    status->setWordWrap(true);
    layout->addWidget(status);
    auto *tabs = new QTabWidget(dialog);
    auto *summary = new QPlainTextEdit(tabs);
    auto *full = new QPlainTextEdit(tabs);
    summary->setReadOnly(true);
    full->setReadOnly(true);
    tabs->addTab(summary, QObject::tr("Summary"));
    tabs->addTab(full, QObject::tr("Full registration"));
    layout->addWidget(tabs);
    auto *search = new QLineEdit(dialog);
    search->setPlaceholderText(QObject::tr("Find in current tab (Enter)"));
    layout->addWidget(search);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, dialog);
    auto *copy = buttons->addButton(QObject::tr("Copy details"), QDialogButtonBox::ActionRole);
    for (auto *button : {copy, buttons->button(QDialogButtonBox::Close)})
        button->setAutoDefault(false);
    copy->setEnabled(false);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::close);
    QObject::connect(copy, &QPushButton::clicked, dialog, [tabs, summary, full] {
        QGuiApplication::clipboard()->setText((tabs->currentIndex() == 0 ? summary : full)->toPlainText());
    });
    QObject::connect(search, &QLineEdit::returnPressed, dialog, [tabs, summary, full, search] {
        auto *text = tabs->currentIndex() == 0 ? summary : full;
        if (!search->text().isEmpty() && !text->find(search->text())) {
            text->moveCursor(QTextCursor::Start);
            text->find(search->text());
        }
    });
    dialog->show();

    auto *manager = new QNetworkAccessManager(dialog);
    const auto fail = [status](const QString &error) {
        status->setText(QObject::tr("WHOIS lookup failed: %1").arg(error));
    };
    const auto bootstrap = address.protocol() == QAbstractSocket::IPv4Protocol
        ? QStringLiteral("https://data.iana.org/rdap/ipv4.json")
        : QStringLiteral("https://data.iana.org/rdap/ipv6.json");
    requestJson(manager, QUrl(bootstrap), [=](const QJsonObject &data, const QString &error) {
        if (!error.isEmpty())
            return fail(error);
        const auto url = registryUrl(data, address);
        if (url.isEmpty())
            return fail(QObject::tr("No HTTPS registration service was found for this address."));
        status->setText(QObject::tr("Looking up %1 at %2...").arg(address.toString(), url.host()));
        requestJson(manager, url, [=](const QJsonObject &record, const QString &lookupError) {
            if (!lookupError.isEmpty())
                return fail(lookupError);
            if (record.value("objectClassName").toString() != QLatin1String("ip network"))
                return fail(QObject::tr("The registry did not return an IP network record."));
            status->setText(QObject::tr("Lookup for %1 via %2. Registration does not identify the "
                                       "specific service or indicate whether traffic is safe.")
                                .arg(address.toString(), url.host()));
            summary->setPlainText(registrationText(record, false));
            full->setPlainText(registrationText(record, true));
            copy->setEnabled(true);
        });
    });
}
}
