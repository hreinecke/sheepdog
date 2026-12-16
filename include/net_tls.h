/*
 * TLS for the sheep protocol
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */
#ifndef __NET_TLS_H__
#define __NET_TLS_H__

#include <stdbool.h>
#include <sys/types.h>
#include <sys/uio.h>

/*
 * TLS sessions are attached to a socket fd: once net_tls_handshake()
 * succeeds, the lib/net.c I/O helpers (do_read(), send_req(), exec_req())
 * transparently encrypt everything on that fd.  A TLS fd is switched to
 * non-blocking mode; the timeouts set with set_{snd,rcv}_timeout() before
 * the handshake are honoured, and expiring them yields EAGAIN just like for
 * a plain socket.  TLS fds must be closed with net_close().
 *
 * Both ends authenticate with an X.509 certificate signed by the CA given
 * to net_tls_init(); only TLS 1.3 is offered.
 */

struct net_tls_config {
	const char *ca_file;	/* PEM CA bundle the peer must chain to */
	const char *cert_file;	/* PEM certificate (chain) of this end */
	const char *key_file;	/* PEM private key of this end */
};

#ifdef HAVE_NET_TLS
int net_tls_init(const struct net_tls_config *cfg);
bool net_tls_enabled(void);
int net_tls_handshake(int fd, bool server);
bool net_tls_active(int fd);
bool net_tls_pending(int fd);
ssize_t net_tls_recv(int fd, void *buf, size_t len);
ssize_t net_tls_sendv(int fd, const struct iovec *iov, int iovcnt);
int net_tls_read_all(int fd, void *buf, size_t len);
int net_tls_writev_all(int fd, const struct iovec *iov, int iovcnt);
#else
#include <errno.h>
static inline int net_tls_init(const struct net_tls_config *cfg)
{
	errno = EOPNOTSUPP;
	return -1;
}
static inline bool net_tls_enabled(void) { return false; }
static inline int net_tls_handshake(int fd, bool server)
{
	errno = EOPNOTSUPP;
	return -1;
}
static inline bool net_tls_active(int fd) { return false; }
static inline bool net_tls_pending(int fd) { return false; }
static inline ssize_t net_tls_recv(int fd, void *buf, size_t len)
{
	errno = EOPNOTSUPP;
	return -1;
}
static inline ssize_t net_tls_sendv(int fd, const struct iovec *iov,
				    int iovcnt)
{
	errno = EOPNOTSUPP;
	return -1;
}
static inline int net_tls_read_all(int fd, void *buf, size_t len)
{
	return -EOPNOTSUPP;
}
static inline int net_tls_writev_all(int fd, const struct iovec *iov,
				     int iovcnt)
{
	return -EOPNOTSUPP;
}
#endif

/* close a socket fd, tearing down its TLS session if it has one */
void net_close(int fd);

#endif /* __NET_TLS_H__ */
