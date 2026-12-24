// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

class QWidget;

enum class HelpTopic {
    Overview,
    Connections,
    Activity,
    Dns,
    Bandwidth,
    Filters,
    Privacy,
    About,
};

void showHelp(QWidget *parent, HelpTopic initialTopic);
