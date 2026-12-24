// SPDX-License-Identifier: GPL-2.0-or-later
#include "dns_tracker.h"
#include <cstdlib>
#include <iostream>

static void check(bool result, const char *description)
{
    if (!result) { std::cerr << "FAIL: " << description << '\n'; std::exit(1); }
}

int main()
{
    dns::Tracker tracker;
    dns::Message query;
    query.id = 42; query.name = "Example.com"; query.type = 1; query.recordClass = 1;
    const dns::Endpoint client{"192.0.2.2", 50000}, server{"192.0.2.1", 53};
    const auto now = dns::Tracker::Time{};
    check(tracker.ingest(query, "UDP", client, server, now).empty(), "queue query");
    dns::Message response = query;
    response.response = true; response.name = "example.COM"; response.answers = {"A: 192.0.2.3"};
    check(tracker.ingest(response, "UDP", {"192.0.2.9", 53}, client, now).empty(), "reject unrelated response");
    const auto matched = tracker.ingest(response, "UDP", server, client, now);
    check(matched.size() == 1 && matched[0].result == "A: 192.0.2.3", "match response");
    check(matched[0].clientPort == client.port && matched[0].serverPort == server.port &&
          matched[0].id == query.id && matched[0].recordClass == query.recordClass,
          "preserve the query's source socket and question metadata for attribution");
    for (const auto &test : {std::pair<uint8_t, const char *>{5, "REFUSED"},
                             {3, "NXDOMAIN"}, {2, "SERVFAIL"}, {12, "DNS error 12"}}) {
        tracker.ingest(query, "UDP", client, server, now);
        response.responseCode = test.first;
        const auto result = tracker.ingest(response, "UDP", server, client, now);
        check(result.size() == 1 && result[0].result == test.second, "display response code");
    }
    response.responseCode = 5;
    response.truncated = true;
    tracker.ingest(query, "UDP", client, server, now);
    const auto truncated = tracker.ingest(response, "UDP", server, client, now);
    check(truncated.size() == 1 && truncated[0].result == "REFUSED (truncated)", "retain truncation warning");
    tracker.ingest(query, "TCP", client, server, now);
    check(tracker.expire(now + std::chrono::seconds(4)).empty(), "do not expire early");
    const auto expired = tracker.expire(now + std::chrono::seconds(5));
    check(expired.size() == 1 && expired[0].timedOut && expired[0].transport == "TCP", "expire query");
    query.id = 43;
    tracker.ingest(query, "UDP", client, server, now);
    tracker.ingest(query, "UDP", client, server, now + std::chrono::seconds(4));
    check(tracker.expire(now + std::chrono::milliseconds(8500)).empty(),
          "refresh timeout for a retransmitted query");
    const auto refreshedExpiry = tracker.expire(now + std::chrono::seconds(9));
    check(refreshedExpiry.size() == 1 && refreshedExpiry[0].timedOut,
          "expire retransmitted query after its refreshed timeout");
    query.id = 44;
    tracker.ingest(query, "UDP", client, server, now);
    auto copied = tracker;
    response.id = query.id;
    response.responseCode = 0;
    response.truncated = false;
    check(copied.ingest(response, "UDP", server, client, now).size() == 1,
          "match response in a copied tracker");
    check(tracker.expire(now + std::chrono::seconds(5)).size() == 1,
          "preserve expiration in the original tracker after copying");
    std::cout << "DNS tracker tests passed\n";
}
