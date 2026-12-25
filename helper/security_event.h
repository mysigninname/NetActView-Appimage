// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include "activity_event.h"

#include <netinet/in.h>

namespace activity {
inline bool isOutboundSecurityEvent(const activity_event &event)
{
    return !event.incoming &&
           ((event.kind == ACTIVITY_TCP_START && event.protocol == IPPROTO_TCP) ||
            (event.kind == ACTIVITY_DATAGRAM && event.protocol == IPPROTO_UDP));
}
}
