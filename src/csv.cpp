// SPDX-License-Identifier: GPL-2.0-or-later
#include "csv.h"

QString csvField(QString value)
{
    const QString trimmed = value.trimmed();
    if ((!value.isEmpty() && QStringLiteral("\t\r\n").contains(value.front())) ||
        (!trimmed.isEmpty() && QStringLiteral("=+-@").contains(trimmed.front())))
        value.prepend(QLatin1Char('\''));
    value.replace(QStringLiteral("\""), QStringLiteral("\"\""));
    return QLatin1Char('"') + value + QLatin1Char('"');
}
