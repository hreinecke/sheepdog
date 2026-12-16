/*
 * OpenSSL backend for sheep protocol TLS
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */
#include <errno.h>
#include <stdlib.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

#include "util.h"
#include "logger.h"
#include "tls-backend.h"

struct tlsb_session {
	SSL *ssl;
	bool established;
	bool key_update;	/* a KeyUpdate is scheduled, not yet sent */
};

static SSL_CTX *ctx;

static void log_ssl_errors(const char *what)
{
	unsigned long e;
	char buf[256];

	e = ERR_get_error();
	if (!e) {
		sd_err("%s", what);
		return;
	}
	do {
		ERR_error_string_n(e, buf, sizeof(buf));
		sd_err("%s: %s", what, buf);
	} while ((e = ERR_get_error()));
}

int tlsb_init(const struct net_tls_config *cfg)
{
	ctx = SSL_CTX_new(TLS_method());
	if (!ctx) {
		log_ssl_errors("failed to create the TLS context");
		return -1;
	}

	if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)) {
		log_ssl_errors("failed to require TLS 1.3");
		goto out;
	}
	if (SSL_CTX_load_verify_locations(ctx, cfg->ca_file, NULL) != 1) {
		log_ssl_errors("failed to load the TLS CA");
		goto out;
	}
	if (SSL_CTX_use_certificate_chain_file(ctx, cfg->cert_file) != 1) {
		log_ssl_errors("failed to load the TLS certificate");
		goto out;
	}
	if (SSL_CTX_use_PrivateKey_file(ctx, cfg->key_file,
					SSL_FILETYPE_PEM) != 1) {
		log_ssl_errors("failed to load the TLS private key");
		goto out;
	}
	if (SSL_CTX_check_private_key(ctx) != 1) {
		log_ssl_errors("TLS key does not match the certificate");
		goto out;
	}

	/* mutual authentication against the CA */
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER |
			   SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
	/*
	 * Long-lived connections, no resumption.  EOF without close_notify
	 * reads as an orderly shutdown: the sheep protocol is length-prefixed,
	 * so the callers detect truncation anyway.
	 */
	SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET |
			    SSL_OP_IGNORE_UNEXPECTED_EOF);
	SSL_CTX_set_num_tickets(ctx, 0);
	SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
	/* lib/tls.c may retry a send from a different (identical) buffer */
	SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE |
			 SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	return 0;
out:
	SSL_CTX_free(ctx);
	ctx = NULL;
	errno = EINVAL;
	return -1;
}

struct tlsb_session *tlsb_new(int fd, bool server)
{
	struct tlsb_session *s = xzalloc(sizeof(*s));

	s->ssl = SSL_new(ctx);
	if (!s->ssl || SSL_set_fd(s->ssl, fd) != 1) {
		log_ssl_errors("failed to create a TLS session");
		SSL_free(s->ssl);
		free(s);
		errno = ENOMEM;
		return NULL;
	}
	if (server)
		SSL_set_accept_state(s->ssl);
	else
		SSL_set_connect_state(s->ssl);
	return s;
}

/* map the result of an SSL I/O call; 0 means the peer shut down */
static ssize_t ssl_result(struct tlsb_session *s, int ret, const char *op)
{
	int err = SSL_get_error(s->ssl, ret);

	switch (err) {
	case SSL_ERROR_WANT_READ:
		return TLSB_WANT_READ;
	case SSL_ERROR_WANT_WRITE:
		return TLSB_WANT_WRITE;
	case SSL_ERROR_ZERO_RETURN:
		return 0;
	case SSL_ERROR_SYSCALL:
		/* a socket error */
		if (!ERR_peek_error()) {
			if (!errno)
				errno = ECONNRESET;
			return TLSB_ERR;
		}
		/* fall through */
	default:
		log_ssl_errors(op);
		errno = EPROTO;
		return TLSB_ERR;
	}
}

int tlsb_handshake(struct tlsb_session *s)
{
	long verify;
	int ret;

	ERR_clear_error();
	errno = 0;
	ret = SSL_do_handshake(s->ssl);
	if (ret != 1) {
		ret = ssl_result(s, ret, "TLS handshake failed");
		if (ret == TLSB_WANT_READ || ret == TLSB_WANT_WRITE)
			return ret;
		verify = SSL_get_verify_result(s->ssl);
		if (verify != X509_V_OK) {
			sd_err("TLS peer certificate rejected: %s",
			       X509_verify_cert_error_string(verify));
			errno = EACCES;
		} else if (ret == 0)
			errno = ECONNRESET;
		return TLSB_ERR;
	}
	s->established = true;

	/* SSL_VERIFY_PEER already enforced this; be explicit */
	if (!SSL_get0_peer_certificate(s->ssl) ||
	    SSL_get_verify_result(s->ssl) != X509_V_OK) {
		sd_err("TLS peer is not authenticated");
		errno = EACCES;
		return TLSB_ERR;
	}
	return 0;
}

ssize_t tlsb_recv(struct tlsb_session *s, void *buf, size_t len)
{
	size_t done;
	int ret;

	ERR_clear_error();
	errno = 0;
	ret = SSL_read_ex(s->ssl, buf, len, &done);
	if (ret == 1)
		return done;
	return ssl_result(s, ret, "TLS receive failed");
}

ssize_t tlsb_send(struct tlsb_session *s, const void *buf, size_t len)
{
	size_t done;
	int ret;

	ERR_clear_error();
	errno = 0;
	ret = SSL_write_ex(s->ssl, buf, len, &done);
	if (ret == 1)
		return done;
	ret = ssl_result(s, ret, "TLS send failed");
	if (ret == 0) {
		errno = EPIPE;
		return TLSB_ERR;
	}
	return ret;
}

int tlsb_key_update(struct tlsb_session *s)
{
	int ret;

	ERR_clear_error();
	if (!s->key_update) {
		if (SSL_key_update(s->ssl, SSL_KEY_UPDATE_NOT_REQUESTED) != 1) {
			log_ssl_errors("TLS key update failed");
			errno = EPROTO;
			return TLSB_ERR;
		}
		s->key_update = true;
	}

	/* SSL_key_update() only schedules it, send it right away */
	errno = 0;
	ret = SSL_do_handshake(s->ssl);
	if (ret == 1) {
		s->key_update = false;
		return 0;
	}
	ret = ssl_result(s, ret, "TLS key update failed");
	if (ret == 0) {
		errno = EPIPE;
		return TLSB_ERR;
	}
	return ret;
}

bool tlsb_pending(struct tlsb_session *s)
{
	return SSL_pending(s->ssl) > 0 || SSL_has_pending(s->ssl);
}

void tlsb_free(struct tlsb_session *s)
{
	if (!s)
		return;
	/* one non-blocking attempt; the fd is about to be closed anyway */
	if (s->established) {
		ERR_clear_error();
		SSL_shutdown(s->ssl);
	}
	ERR_clear_error();
	SSL_free(s->ssl);
	free(s);
}
