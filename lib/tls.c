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
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/socket.h>

#include "util.h"
#include "logger.h"
#include "net.h"
#include "net_tls.h"

#ifdef HAVE_NET_TLS
#include "tls-backend.h"

/*
 * Sessions are looked up by fd so that the fd-based lib/net.c API keeps
 * working unchanged.  The table is sized by the hard RLIMIT_NOFILE (capped)
 * and never reallocated, so lookups need no lock.
 */
#define MAX_TLS_FDS		(1 << 20)
/* plaintext gathered per record when sending small iovecs (max TLS record) */
#define TLS_STAGE_SIZE		16384
#define TLS_HANDSHAKE_TIMEOUT	(MAX_POLLTIME * 1000)	/* ms */
/*
 * Rekey (TLS 1.3 KeyUpdate) before sending, after this much data was sent
 * with the current key, or when it is older than this.  Well within the
 * AES-GCM limit of 2^24.5 full-size records per key.  Each end rekeys the
 * direction it sends in.
 */
#ifndef TLS_REKEY_BYTES
#define TLS_REKEY_BYTES		(10ULL << 30)
#endif
#ifndef TLS_REKEY_INTERVAL
#define TLS_REKEY_INTERVAL	(60 * 60 * 1000)	/* ms */
#endif
/* gnutls drops a connection which receives more than 8 KeyUpdates/s */
#define TLS_REKEY_MIN_INTERVAL	1000	/* ms */

struct net_tls_session {
	struct tlsb_session *b;
	/*
	 * Serializes the backend calls; rx and tx of a connection may run on
	 * different threads.  Never held while waiting for the fd.
	 */
	struct sd_mutex lock;
	int rcv_timeout;	/* ms, -1 for none */
	int snd_timeout;	/* ms, -1 for none */

	/* rekeying, protected by lock */
	uint64_t key_sent;	/* bytes sent with the current key */
	int64_t key_time;	/* when the current key was set up, ms */
	bool send_pending;	/* tlsb_send() must be repeated first */
	bool key_update;	/* tlsb_key_update() must be repeated first */
};

static struct net_tls_session **sessions;
static int max_sessions;
static bool tls_enabled;

int net_tls_init(const struct net_tls_config *cfg)
{
	struct rlimit rl;

	if (!cfg->ca_file || !cfg->cert_file || !cfg->key_file) {
		sd_err("TLS needs a CA, a certificate and a private key");
		errno = EINVAL;
		return -1;
	}

	if (getrlimit(RLIMIT_NOFILE, &rl) < 0) {
		sd_err("failed to get the fd limit: %m");
		return -1;
	}
	if (rl.rlim_max == RLIM_INFINITY || rl.rlim_max > MAX_TLS_FDS)
		max_sessions = MAX_TLS_FDS;
	else
		max_sessions = rl.rlim_max;
	sessions = xcalloc(max_sessions, sizeof(*sessions));

	if (tlsb_init(cfg) < 0)
		return -1;

	/* the TLS libraries write to the socket without MSG_NOSIGNAL */
	signal(SIGPIPE, SIG_IGN);
	tls_enabled = true;
	return 0;
}

bool net_tls_enabled(void)
{
	return tls_enabled;
}

static struct net_tls_session *lookup_session(int fd)
{
	if (!sessions || fd < 0 || fd >= max_sessions)
		return NULL;
	return __atomic_load_n(&sessions[fd], __ATOMIC_ACQUIRE);
}

bool net_tls_active(int fd)
{
	return lookup_session(fd) != NULL;
}

static void free_session(struct net_tls_session *s)
{
	if (s->b)
		tlsb_free(s->b);
	sd_destroy_mutex(&s->lock);
	free(s);
}

/* socket timeout in ms as set by set_{snd,rcv}_timeout(), -1 for none */
static int get_sock_timeout(int fd, int optname)
{
	struct timeval tv;
	socklen_t len = sizeof(tv);

	if (getsockopt(fd, SOL_SOCKET, optname, &tv, &len) < 0 ||
	    (tv.tv_sec == 0 && tv.tv_usec == 0))
		return -1;
	return tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static int64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* wait until the fd is ready for what the backend asked for */
static int tls_wait(int fd, int want, int timeout)
{
	struct pollfd pfd = {
		.fd = fd,
		.events = want == TLSB_WANT_WRITE ? POLLOUT : POLLIN,
	};
	int ret;

	for (;;) {
		ret = poll(&pfd, 1, timeout);
		/* errors are left to the next backend call to report */
		if (ret > 0)
			return 0;
		if (ret == 0) {
			errno = EAGAIN;
			return -1;
		}
		if (errno != EINTR)
			return -1;
	}
}

int net_tls_handshake(int fd, bool server)
{
	struct net_tls_session *s, *old;
	int flags, ret, err, timeout;
	int64_t deadline;

	if (!tls_enabled) {
		errno = EOPNOTSUPP;
		return -1;
	}
	if (fd >= max_sessions) {
		sd_err("fd %d exceeds the TLS session table (%d)", fd,
		       max_sessions);
		errno = EMFILE;
		return -1;
	}

	flags = fcntl(fd, F_GETFL);
	if (flags < 0)
		return -1;

	s = xzalloc(sizeof(*s));
	sd_init_mutex(&s->lock);
	s->rcv_timeout = get_sock_timeout(fd, SO_RCVTIMEO);
	s->snd_timeout = get_sock_timeout(fd, SO_SNDTIMEO);

	if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
		goto fail;

	s->b = tlsb_new(fd, server);
	if (!s->b)
		goto fail;

	deadline = now_ms() + TLS_HANDSHAKE_TIMEOUT;
	while ((ret = tlsb_handshake(s->b)) != 0) {
		if (ret == TLSB_ERR)
			goto fail;
		timeout = deadline - now_ms();
		if (timeout <= 0) {
			sd_err("TLS handshake timed out");
			errno = ETIMEDOUT;
			goto fail;
		}
		if (tls_wait(fd, ret, timeout) < 0) {
			if (errno == EAGAIN) {
				sd_err("TLS handshake timed out");
				errno = ETIMEDOUT;
			}
			goto fail;
		}
	}

	s->key_time = now_ms();
	old = __atomic_exchange_n(&sessions[fd], s, __ATOMIC_ACQ_REL);
	if (old) {
		/* the fd was closed with close() instead of net_close() */
		sd_err("BUG: stale TLS session on fd %d", fd);
		free_session(old);
	}
	return 0;
fail:
	err = errno;
	free_session(s);
	fcntl(fd, F_SETFL, flags);
	errno = err;
	return -1;
}

bool net_tls_pending(int fd)
{
	struct net_tls_session *s = lookup_session(fd);
	bool ret;

	if (!s)
		return false;
	sd_mutex_lock(&s->lock);
	ret = tlsb_pending(s->b);
	sd_mutex_unlock(&s->lock);
	return ret;
}

ssize_t net_tls_recv(int fd, void *buf, size_t len)
{
	struct net_tls_session *s = lookup_session(fd);
	ssize_t ret;
	int err;

	if (!s) {
		errno = EBADF;
		return -1;
	}

	for (;;) {
		sd_mutex_lock(&s->lock);
		ret = tlsb_recv(s->b, buf, len);
		err = errno;
		sd_mutex_unlock(&s->lock);
		if (ret >= 0)
			return ret;
		if (ret == TLSB_ERR) {
			errno = err;
			return -1;
		}
		if (tls_wait(fd, ret, s->rcv_timeout) < 0)
			return -1;
	}
}

/*
 * Rekey if due, called with the lock held before sending.  Returns 0 to go
 * on sending, or a TLSB_* code.
 */
static int tls_rekey(struct net_tls_session *s)
{
	int ret;

	/* the libraries insist on a send being repeated before anything else */
	if (s->send_pending)
		return 0;
	if (!s->key_update) {
		int64_t age = now_ms() - s->key_time;

		if (age < TLS_REKEY_MIN_INTERVAL)
			return 0;
		if (s->key_sent < TLS_REKEY_BYTES && age < TLS_REKEY_INTERVAL)
			return 0;
	}

	ret = tlsb_key_update(s->b);
	if (ret == TLSB_WANT_READ || ret == TLSB_WANT_WRITE) {
		s->key_update = true;
		return ret;
	}
	s->key_update = false;
	if (ret == 0) {
		sd_debug("TLS key update after %" PRIu64 " bytes",
			 s->key_sent);
		s->key_sent = 0;
		s->key_time = now_ms();
	}
	return ret;
}

/*
 * Send the start of the iovec array, returning the number of bytes sent.
 *
 * Small iovecs (e.g. a request header followed by its data) are gathered
 * into one record instead of being sent as separate records.  After a
 * timeout (EAGAIN) the caller must retry with the same remaining data, as
 * required by the TLS libraries.
 */
ssize_t net_tls_sendv(int fd, const struct iovec *iov, int iovcnt)
{
	struct net_tls_session *s = lookup_session(fd);
	char stage[TLS_STAGE_SIZE];
	const void *buf;
	size_t len;
	ssize_t ret;
	int err;

	if (!s) {
		errno = EBADF;
		return -1;
	}

	while (iovcnt && !iov->iov_len) {
		iov++;
		iovcnt--;
	}
	if (!iovcnt)
		return 0;

	if (iovcnt == 1 || iov->iov_len >= TLS_STAGE_SIZE) {
		buf = iov->iov_base;
		len = iov->iov_len;
	} else {
		len = 0;
		for (int i = 0; i < iovcnt && len < TLS_STAGE_SIZE; i++) {
			size_t n = min(iov[i].iov_len, TLS_STAGE_SIZE - len);

			memcpy(stage + len, iov[i].iov_base, n);
			len += n;
		}
		buf = stage;
	}

	for (;;) {
		sd_mutex_lock(&s->lock);
		ret = tls_rekey(s);
		if (!ret) {
			ret = tlsb_send(s->b, buf, len);
			s->send_pending = ret == TLSB_WANT_READ ||
					  ret == TLSB_WANT_WRITE;
			if (ret > 0)
				s->key_sent += ret;
		}
		err = errno;
		sd_mutex_unlock(&s->lock);
		if (ret >= 0)
			return ret;
		if (ret == TLSB_ERR) {
			errno = err;
			return -1;
		}
		if (tls_wait(fd, ret, s->snd_timeout) < 0)
			return -1;
	}
}

/* read exactly len bytes; 0 or -errno */
int net_tls_read_all(int fd, void *buf, size_t len)
{
	ssize_t ret;

	while (len) {
		ret = net_tls_recv(fd, buf, len);
		if (ret == 0)
			return -ECONNRESET;
		if (ret < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		buf = (char *)buf + ret;
		len -= ret;
	}
	return 0;
}

#define MAX_WRITEV_ALL_IOV 8

/* write all of the iovec array; 0 or -errno */
int net_tls_writev_all(int fd, const struct iovec *iov_in, int iovcnt)
{
	struct iovec iov_buf[MAX_WRITEV_ALL_IOV], *iov = iov_buf;
	ssize_t ret;

	sd_assert(iovcnt <= MAX_WRITEV_ALL_IOV);
	memcpy(iov_buf, iov_in, sizeof(*iov) * iovcnt);

	while (iovcnt) {
		ret = net_tls_sendv(fd, iov, iovcnt);
		if (ret < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		while (iovcnt && (size_t)ret >= iov->iov_len) {
			ret -= iov->iov_len;
			iov++;
			iovcnt--;
		}
		if (iovcnt) {
			iov->iov_base = (char *)iov->iov_base + ret;
			iov->iov_len -= ret;
		}
	}
	return 0;
}

void net_close(int fd)
{
	struct net_tls_session *s = NULL;

	if (sessions && fd >= 0 && fd < max_sessions)
		s = __atomic_exchange_n(&sessions[fd], NULL, __ATOMIC_ACQ_REL);
	if (s) {
		sd_mutex_lock(&s->lock);
		tlsb_free(s->b);
		s->b = NULL;
		sd_mutex_unlock(&s->lock);
		free_session(s);
	}
	close(fd);
}

#else /* !HAVE_NET_TLS */

void net_close(int fd)
{
	close(fd);
}

#endif
