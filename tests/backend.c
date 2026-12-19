/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <arpa/inet.h>
#include <errno.h>
#include <glib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "filter.h"
#include "net.h"

static void test_filter(void)
{
	Filter *filter = ParseFilter("tcp !blocked", NULL);
	g_assert_true(IsFiltered("tcp listener", filter, casSensitive));
	g_assert_false(IsFiltered("tcp blocked", filter, casSensitive));
	g_assert_false(IsFiltered("udp listener", filter, casSensitive));
	g_assert_true(IsFiltered("TCP listener", filter, casInsensitiveLibc));
	FreeFilter(filter);

	filter = ParseFilter("(tcp OR udp) !blocked", NULL);
	g_assert_true(IsFiltered("udp listener", filter, casSensitive));
	g_assert_false(IsFiltered("udp blocked", filter, casSensitive));
	FreeFilter(filter);
}

static void test_live_sockets(void)
{
	const int types[] = {SOCK_STREAM, SOCK_DGRAM};
	const int protocols[] = {NC_PROTOCOL_TCP, NC_PROTOCOL_UDP};
	int sockets[G_N_ELEMENTS(types)];
	int ports[G_N_ELEMENTS(types)];
	NetConnection *connections = NULL;

	for (size_t i = 0; i < G_N_ELEMENTS(types); i++) {
		struct sockaddr_in addr = {0};
		socklen_t length = sizeof(addr);
		sockets[i] = socket(AF_INET, types[i], 0);
		g_assert_cmpint(sockets[i], >=, 0);
		addr.sin_family = AF_INET;
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		g_assert_cmpint(bind(sockets[i], (struct sockaddr *)&addr, sizeof(addr)), ==, 0);
		g_assert_cmpint(getsockname(sockets[i], (struct sockaddr *)&addr, &length), ==, 0);
		if (types[i] == SOCK_STREAM)
			g_assert_cmpint(listen(sockets[i], 1), ==, 0);
		ports[i] = ntohs(addr.sin_port);
	}

	nactv_net_init();
	NetReadReport report;
	unsigned int count = get_net_connections_report(&connections, &report);
	g_assert_cmpint(report.proc_error, ==, 0);
	g_assert_cmpint(report.protocol_errors[NC_PROTOCOL_TCP], ==, 0);
	g_assert_cmpint(report.protocol_errors[NC_PROTOCOL_UDP], ==, 0);
	for (size_t i = 0; i < G_N_ELEMENTS(types); i++) {
		gboolean found = FALSE;
		for (unsigned int j = 0; j < count; j++) {
			NetConnection *c = &connections[j];
			if (c->protocol == protocols[i] && c->localport == ports[i] &&
			    c->pid == getpid() && g_strcmp0(c->localaddress, "127.0.0.1") == 0 &&
			    (types[i] != SOCK_STREAM || c->state == NC_TCP_LISTEN)) {
				found = TRUE;
				break;
			}
		}
		g_assert_true(found);
	}
	free_net_connections(connections, count);
	nactv_net_free();
	for (size_t i = 0; i < G_N_ELEMENTS(types); i++)
		g_assert_cmpint(close(sockets[i]), ==, 0);
}

int main(int argc, char **argv)
{
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/filter/operators", test_filter);
	g_test_add_func("/network/live-ipv4-sockets", test_live_sockets);
	return g_test_run();
}
