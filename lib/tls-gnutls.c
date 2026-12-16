/*
 * gnutls backend for sheep protocol TLS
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

#include <gnutls/gnutls.h>
#include <gnutls/x509.h>

#include "util.h"
#include "logger.h"
#include "tls-backend.h"

struct tlsb_session {
	gnutls_session_t session;
	bool established;
};

static gnutls_certificate_credentials_t xcred;
static gnutls_priority_t priority;

int tlsb_init(const struct net_tls_config *cfg)
{
	int ret;

	/*
	 * dog skips the implicit initialization (GNUTLS_SKIP_GLOBAL_INIT);
	 * the call is reference counted, so harmless where gnutls is set up
	 */
	ret = gnutls_global_init();
	if (ret < 0) {
		sd_err("failed to initialize gnutls: %s", gnutls_strerror(ret));
		return -1;
	}

	ret = gnutls_certificate_allocate_credentials(&xcred);
	if (ret < 0) {
		sd_err("failed to allocate TLS credentials: %s",
		       gnutls_strerror(ret));
		return -1;
	}

	ret = gnutls_certificate_set_x509_trust_file(xcred, cfg->ca_file,
						     GNUTLS_X509_FMT_PEM);
	if (ret <= 0) {
		sd_err("failed to load TLS CA '%s': %s", cfg->ca_file,
		       ret ? gnutls_strerror(ret) : "no certificates found");
		goto out_cred;
	}

	ret = gnutls_certificate_set_x509_key_file(xcred, cfg->cert_file,
						   cfg->key_file,
						   GNUTLS_X509_FMT_PEM);
	if (ret < 0) {
		sd_err("failed to load TLS certificate '%s' / key '%s': %s",
		       cfg->cert_file, cfg->key_file, gnutls_strerror(ret));
		goto out_cred;
	}

	ret = gnutls_priority_init2(&priority, "-VERS-ALL:+VERS-TLS1.3",
				    NULL, GNUTLS_PRIORITY_INIT_DEF_APPEND);
	if (ret < 0) {
		sd_err("failed to set the TLS priorities: %s",
		       gnutls_strerror(ret));
		goto out_cred;
	}
	return 0;

out_cred:
	gnutls_certificate_free_credentials(xcred);
	xcred = NULL;
	errno = EINVAL;
	return -1;
}

struct tlsb_session *tlsb_new(int fd, bool server)
{
	struct tlsb_session *s = xzalloc(sizeof(*s));
	unsigned int flags = GNUTLS_NONBLOCK | GNUTLS_NO_TICKETS;
	int ret;

	ret = gnutls_init(&s->session,
			  flags | (server ? GNUTLS_SERVER : GNUTLS_CLIENT));
	if (ret < 0) {
		sd_err("failed to create a TLS session: %s",
		       gnutls_strerror(ret));
		free(s);
		errno = ENOMEM;
		return NULL;
	}

	ret = gnutls_priority_set(s->session, priority);
	if (ret >= 0)
		ret = gnutls_credentials_set(s->session,
					     GNUTLS_CRD_CERTIFICATE, xcred);
	if (ret < 0) {
		sd_err("failed to set up a TLS session: %s",
		       gnutls_strerror(ret));
		gnutls_deinit(s->session);
		free(s);
		errno = EINVAL;
		return NULL;
	}

	if (server)
		gnutls_certificate_server_set_request(s->session,
						      GNUTLS_CERT_REQUIRE);
	gnutls_transport_set_int(s->session, fd);
	return s;
}

static int want(struct tlsb_session *s)
{
	return gnutls_record_get_direction(s->session) ?
		TLSB_WANT_WRITE : TLSB_WANT_READ;
}

/* the peer must present a certificate chaining to our CA */
static int verify_peer(struct tlsb_session *s)
{
	unsigned int status, list_size = 0;
	gnutls_datum_t out;
	int ret;

	if (!gnutls_certificate_get_peers(s->session, &list_size) ||
	    !list_size) {
		sd_err("TLS peer did not send a certificate");
		return -1;
	}

	ret = gnutls_certificate_verify_peers2(s->session, &status);
	if (ret < 0) {
		sd_err("failed to verify the TLS peer certificate: %s",
		       gnutls_strerror(ret));
		return -1;
	}
	if (status) {
		ret = gnutls_certificate_verification_status_print(
			status, GNUTLS_CRT_X509, &out, 0);
		sd_err("TLS peer certificate rejected: %s",
		       ret < 0 ? "unknown reason" : (char *)out.data);
		if (ret >= 0)
			gnutls_free(out.data);
		return -1;
	}
	return 0;
}

int tlsb_handshake(struct tlsb_session *s)
{
	int ret;

	do {
		ret = gnutls_handshake(s->session);
	} while (ret < 0 && !gnutls_error_is_fatal(ret) &&
		 ret != GNUTLS_E_AGAIN);

	if (ret == GNUTLS_E_AGAIN)
		return want(s);
	if (ret < 0) {
		sd_err("TLS handshake failed: %s", gnutls_strerror(ret));
		errno = EPROTO;
		return TLSB_ERR;
	}

	s->established = true;
	if (verify_peer(s) < 0) {
		errno = EACCES;
		return TLSB_ERR;
	}
	return 0;
}

static ssize_t record_error(struct tlsb_session *s, ssize_t ret,
			    const char *op)
{
	if (ret == GNUTLS_E_AGAIN)
		return want(s);
	if (ret == GNUTLS_E_PUSH_ERROR || ret == GNUTLS_E_PULL_ERROR) {
		errno = ECONNRESET;
		return TLSB_ERR;
	}
	sd_err("TLS %s failed: %s", op, gnutls_strerror(ret));
	errno = EPROTO;
	return TLSB_ERR;
}

ssize_t tlsb_recv(struct tlsb_session *s, void *buf, size_t len)
{
	ssize_t ret;

	do {
		ret = gnutls_record_recv(s->session, buf, len);
	} while (ret < 0 && ret != GNUTLS_E_AGAIN &&
		 !gnutls_error_is_fatal(ret));

	if (ret >= 0)
		return ret;
	/*
	 * EOF without close_notify; the sheep protocol is length-prefixed,
	 * so truncation is detected by the callers anyway
	 */
	if (ret == GNUTLS_E_PREMATURE_TERMINATION)
		return 0;
	return record_error(s, ret, "receive");
}

ssize_t tlsb_send(struct tlsb_session *s, const void *buf, size_t len)
{
	ssize_t ret;

	do {
		ret = gnutls_record_send(s->session, buf, len);
	} while (ret == GNUTLS_E_INTERRUPTED);

	if (ret > 0)
		return ret;
	if (ret == 0) {
		errno = EPIPE;
		return TLSB_ERR;
	}
	return record_error(s, ret, "send");
}

int tlsb_key_update(struct tlsb_session *s)
{
	int ret;

	do {
		ret = gnutls_session_key_update(s->session, 0);
	} while (ret == GNUTLS_E_INTERRUPTED);

	if (ret == GNUTLS_E_SUCCESS)
		return 0;
	return record_error(s, ret, "key update");
}

bool tlsb_pending(struct tlsb_session *s)
{
	return gnutls_record_check_pending(s->session) > 0;
}

void tlsb_free(struct tlsb_session *s)
{
	if (!s)
		return;
	/* one non-blocking attempt; the fd is about to be closed anyway */
	if (s->established)
		gnutls_bye(s->session, GNUTLS_SHUT_WR);
	gnutls_deinit(s->session);
	free(s);
}
