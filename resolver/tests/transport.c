/* Exercise the helper on inherited, connected Unix datagram sockets.
 * Only nameserver configuration and socket transport are substituted.
 * The event loop, query IDs, wire codec and helper IPC are the real ones.
 */
#include <ratbox_lib.h>
#include "../res.h"
#include "../reslib.h"

static int
test_res_init(void)
{
#ifdef RB_IPV6
	const char *server = "2001:db8::53";
#else
	const char *server = "192.0.2.53";
#endif
	if(!rb_inet_pton_sock(server, (struct sockaddr *)&irc_nsaddr_list[0]))
		abort();
	irc_nscount = 1;
	return 0;
}

static rb_fde_t *
test_socket(int family, int type, int proto, const char *note)
{
	static const char *fds;
	char *end;
	int fd, local_fd;

	if(fds == NULL)
		fds = getenv("TEST_DNS_FDS");
	if(fds == NULL || *fds == '\0')
		return NULL;
	fd = strtol(fds, &end, 10);
	fds = (*end == ',') ? end + 1 : end;
	/* Move it into the descriptor range used by the event backend. */
	local_fd = dup(fd);
	close(fd);
	if(local_fd < 0)
		return NULL;
	return rb_open(local_fd, RB_FD_SOCKET, note);
}

static int
test_bind(int fd, const struct sockaddr *ip, rb_socklen_t len)
{
	/* The supplied endpoint is already connected. */
	return 0;
}

static ssize_t
test_sendto(int fd, const void *buf, size_t size, int flags,
	    const struct sockaddr *ip, rb_socklen_t len)
{
	return write(fd, buf, size);
}

static ssize_t
test_recvfrom(int fd, void *buf, size_t size, int flags,
	      struct sockaddr *ip, rb_socklen_t *len)
{
	*len = GET_SS_LEN(&irc_nsaddr_list[0]);
	memcpy(ip, &irc_nsaddr_list[0], *len);
	return read(fd, buf, size);
}

#define irc_res_init test_res_init
#define rb_socket test_socket
#define bind test_bind
#define sendto test_sendto
#define recvfrom test_recvfrom
#include "../res.c"
