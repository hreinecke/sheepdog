/*
 * TLS library backend interface for lib/tls.c
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */
#ifndef __TLS_BACKEND_H__
#define __TLS_BACKEND_H__

#include <stdbool.h>
#include <sys/types.h>

#include "net_tls.h"

/*
 * All calls operate on a non-blocking fd and never wait; they are
 * serialized per session by lib/tls.c.  An operation that returns
 * TLSB_WANT_READ or TLSB_WANT_WRITE must be repeated with the same
 * arguments once the fd is ready.  TLSB_ERR sets errno.
 */
#define TLSB_ERR	(-1)
#define TLSB_WANT_READ	(-2)
#define TLSB_WANT_WRITE	(-3)

struct tlsb_session;

int tlsb_init(const struct net_tls_config *cfg);
struct tlsb_session *tlsb_new(int fd, bool server);
/* 0 once the handshake completed and the peer certificate was verified */
int tlsb_handshake(struct tlsb_session *s);
/* bytes received, 0 on orderly shutdown by the peer */
ssize_t tlsb_recv(struct tlsb_session *s, void *buf, size_t len);
/* bytes sent (at least 1) */
ssize_t tlsb_send(struct tlsb_session *s, const void *buf, size_t len);
/*
 * Send a TLS 1.3 KeyUpdate and switch to a new key for sending; 0 once it
 * is sent.  The peer isn't asked to update its key: it rekeys on its own,
 * and gnutls fails when KeyUpdates asking for one cross on the wire,
 * contrary to RFC 8446 4.6.3.  Must not be called while a tlsb_send() is to be
 * repeated, nor tlsb_send() while a tlsb_key_update() is.
 */
int tlsb_key_update(struct tlsb_session *s);
/* true if tlsb_recv() can return data without reading from the fd */
bool tlsb_pending(struct tlsb_session *s);
/* best-effort close_notify, then free; does not close the fd */
void tlsb_free(struct tlsb_session *s);

#endif /* __TLS_BACKEND_H__ */
