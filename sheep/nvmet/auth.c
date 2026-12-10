/* SPDX-License-Identifier: DUAL GPL-2.0/BSD */
/*
 * auth.c
 * NVMe-over-fabrics authentication
 *
 * Copyright (c) 2026 Hannes Reinecke <hare@suse.de>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <endian.h>
#include <sys/socket.h>
#include <arpa/inet.h>

#include "sheep.h"
#include "nofuse.h"
#include "ops.h"
#include "nvme.h"
#include "tcp.h"
#include "crypto.h"

#ifdef HAVE_GNUTLS
#include <gnutls/gnutls.h>
#include <gnutls/abstract.h>
#include <gnutls/x509.h>
#include <gnutls/crypto.h>
#endif

uint32_t auth_seqnum = 1;

static const struct auth_hmac_map {
	char name[16];
} hmac_map[] = {
	[NVME_AUTH_HASH_UNDEF] = { .name = "undef" },
	[NVME_AUTH_HASH_SHA256] = { .name = "sha256" },
	[NVME_AUTH_HASH_SHA384] = { .name = "sha384" },
	[NVME_AUTH_HASH_SHA512] = { .name = "sha512" },
};

static const char *auth_hmac_name(uint8_t shash_id)
{
	if (shash_id >= ARRAY_SIZE(hmac_map))
		return NULL;
	return hmac_map[shash_id].name;
}

static const struct auth_dhgroup_map {
	char name[16];
} dhgroup_map[] = {
	[NVME_AUTH_DHGROUP_NULL] = { .name = "null" },
	[NVME_AUTH_DHGROUP_2048] = { .name = "ffdhe2048" },
	[NVME_AUTH_DHGROUP_3072] = { .name = "ffdhe3072" },
	[NVME_AUTH_DHGROUP_4096] = { .name = "ffdhe4096" },
	[NVME_AUTH_DHGROUP_6144] = { .name = "ffdhe6144" },
	[NVME_AUTH_DHGROUP_8192] = { .name = "ffdhe8192" },
};

static const char *auth_dhgroup_name(uint8_t dhgroup_id)
{
	if (dhgroup_id >= ARRAY_SIZE(dhgroup_map))
		return NULL;
	return dhgroup_map[dhgroup_id].name;
}

static uint8_t setup_auth(struct nofuse_queue *ep, struct ep_qe *qe, bool reset)
{
	int ret = 0;
	struct nofuse_ctrl *ctrl = ep->ctrl;

	if (!ctrl->host_configured) {
		ctrl_info(ep, "host %s not configured", ctrl->hostnqn);
		return NVME_AUTH_DHCHAP_FAILURE_FAILED;
	}

	if (!reset && ep->tls_started) {
		ctrl_info(ep, "host %s tls enabled\n", ctrl->hostnqn);
		return NVME_AUTH_DHCHAP_FAILURE_FAILED;
	}

	return ret;
}

static void reset_auth(struct nofuse_queue_auth *auth)
{
}


static int auth_ctrl_sesskey(struct nofuse_queue *ep,
			     const uint8_t *pkey, int pkey_size)
{
	struct nofuse_queue_auth *auth = &ep->auth;
	int ret;

	auth->dhchap_skey_len = nvme_dhchap_hash_len(auth->shash_id);
	auth->dhchap_skey = xzalloc(auth->dhchap_skey_len);
	if (!auth->dhchap_skey)
		return -ENOMEM;
	ret = auth_gen_session_key(auth, pkey, pkey_size,
				   auth->dhchap_skey,
				   auth->dhchap_skey_len);
	if (ret)
		ctrl_info(ep, "failed to compute session key, err %d", ret);
	return ret;
}

static uint8_t auth_negotiate(struct nofuse_queue *ep, struct ep_qe *qe,
			      void *d, uint32_t tl)
{
	struct nofuse_queue_auth *auth = &qe->ep->auth;
	struct nvmf_auth_dhchap_negotiate_data *data = d;
	int i, hmac_id = -1, keylen_hmac_id = -1, fallback_hmac_id = -1;
	int dhgid = -1;
	bool null_dhgid = false;

	if (tl < sizeof(*data) +
	    sizeof(struct nvmf_auth_dhchap_protocol_descriptor))
		return NVME_AUTH_DHCHAP_FAILURE_INCORRECT_PAYLOAD;

	ctrl_info(ep, "data sc_d %d napd %d authid %d halen %d dhlen %d",
		   data->sc_c, data->napd,
		   data->auth_protocol[0].dhchap.authid,
		   data->auth_protocol[0].dhchap.halen,
		   data->auth_protocol[0].dhchap.dhlen);
	auth->dhchap_tid = le16toh(data->t_id);
	auth->sc_c = data->sc_c;
	if (data->sc_c != NVME_AUTH_SECP_NOSC) {
		/* Secure concatenation can only be enabled on the admin queue */
		if (ep->qid)
			return NVME_AUTH_DHCHAP_FAILURE_CONCAT_MISMATCH;
		switch (data->sc_c) {
		case NVME_AUTH_SECP_NEWTLSPSK:
			if (ep->tls_started)
				return NVME_AUTH_DHCHAP_FAILURE_CONCAT_MISMATCH;
			break;
		case NVME_AUTH_SECP_REPLACETLSPSK:
			if (!ep->tls_started)
				return NVME_AUTH_DHCHAP_FAILURE_CONCAT_MISMATCH;
			break;
		default:
			return NVME_AUTH_DHCHAP_FAILURE_CONCAT_MISMATCH;
		}
	}

	if (data->napd != 1)
		return NVME_AUTH_DHCHAP_FAILURE_HASH_UNUSABLE;

	if (data->auth_protocol[0].dhchap.authid !=
	    NVME_AUTH_DHCHAP_AUTH_ID)
		return NVME_AUTH_DHCHAP_FAILURE_INCORRECT_PAYLOAD;

	/* the hash IDs are idlist[0..29], the DH group IDs idlist[30..59] */
	if (data->auth_protocol[0].dhchap.halen >
	    NVME_AUTH_DHCHAP_MAX_HASH_IDS ||
	    data->auth_protocol[0].dhchap.dhlen >
	    NVME_AUTH_DHCHAP_MAX_DH_IDS)
		return NVME_AUTH_DHCHAP_FAILURE_INCORRECT_PAYLOAD;

	/*
	 * The keys may have changed since the last authentication, read
	 * them again, like a kernel target does.
	 */
	if (read_dhchap_keys(ep->ctrl->hostnqn, ep->ctrl->subsys->nqn,
			     auth) < 0)
		return NVME_AUTH_DHCHAP_FAILURE_FAILED;

	/*
	 * Select the hash set for the host if the host offers it, else the
	 * one matching the length of the host key, else the first usable
	 * one the host offers.
	 */
	for (i = 0; i < data->auth_protocol[0].dhchap.halen; i++) {
		uint8_t tmp_hmac_id = data->auth_protocol[0].dhchap.idlist[i];
		size_t hmac_len = nvme_dhchap_hash_len(tmp_hmac_id);

		if (!hmac_len)
			continue;
		if (auth->hash && tmp_hmac_id == auth->hash) {
			hmac_id = tmp_hmac_id;
			break;
		}
		if (keylen_hmac_id < 0 && hmac_len == auth->host_key.len)
			keylen_hmac_id = tmp_hmac_id;
		if (fallback_hmac_id < 0)
			fallback_hmac_id = tmp_hmac_id;
	}
	if (hmac_id < 0) {
		if (auth->hash)
			ctrl_info(ep, "configured HMAC %s not offered",
				  auth_hmac_name(auth->hash));
		hmac_id = keylen_hmac_id >= 0 ?
			keylen_hmac_id : fallback_hmac_id;
	}
	if (hmac_id < 0) {
		ctrl_info(ep, "No usable HMAC found");
		return NVME_AUTH_DHCHAP_FAILURE_HASH_UNUSABLE;
	}
	auth->shash_id = hmac_id;
	ctrl_info(ep, "Selected HMAC %s (%u)",
		  auth_hmac_name(auth->shash_id), auth->shash_id);

	/* Select the DH group set for the host if the host offers it */
	if (auth->dhgroup >= 0 &&
	    (auth->dhgroup == NVME_AUTH_DHGROUP_NULL ||
	     auth_dhgroup_name(auth->dhgroup))) {
		for (i = 0; i < data->auth_protocol[0].dhchap.dhlen; i++) {
			if (data->auth_protocol[0].dhchap.idlist[i + 30] ==
			    auth->dhgroup) {
				dhgid = auth->dhgroup;
				break;
			}
		}
		if (dhgid < 0)
			ctrl_info(ep, "configured DH group %s not offered",
				  auth_dhgroup_name(auth->dhgroup));
	}
	if (dhgid == NVME_AUTH_DHGROUP_NULL) {
		null_dhgid = true;
		dhgid = -1;
	} else if (dhgid < 0) {
		for (i = 0; i < data->auth_protocol[0].dhchap.dhlen; i++) {
			int tmp_dhgid =
				data->auth_protocol[0].dhchap.idlist[i + 30];

			if (tmp_dhgid == NVME_AUTH_DHGROUP_NULL)
				null_dhgid = true;
			else if (auth_dhgroup_name(tmp_dhgid) &&
				 auth->host_key.hash != 0) {
				dhgid = tmp_dhgid;
				break;
			}
		}
	}
	if (dhgid < 0) {
		if (!null_dhgid) {
			ctrl_info(ep, "no usable DH group found");
			return NVME_AUTH_DHCHAP_FAILURE_DHGROUP_UNUSABLE;
		}
		auth->dh_gid = NVME_AUTH_DHGROUP_NULL;
		auth->dh_gid_size = 0;
	} else if (setup_dhgroup(ep, dhgid) < 0) {
		ctrl_info(ep, "Failed to setup DH group");
		return NVME_AUTH_DHCHAP_FAILURE_DHGROUP_UNUSABLE;
	}
	ctrl_info(ep, "selected DH group %s (%d)",
		  auth_dhgroup_name(auth->dh_gid), auth->dh_gid);
	/* The generated PSK is derived from the DH session key */
	if (auth->sc_c != NVME_AUTH_SECP_NOSC &&
	    auth->dh_gid == NVME_AUTH_DHGROUP_NULL) {
		ctrl_info(ep, "secure concatenation needs a DH group");
		return NVME_AUTH_DHCHAP_FAILURE_DHGROUP_UNUSABLE;
	}
	return 0;
}

/*
 * Generate the TLS PSK for secure channel concatenation once the host is
 * authenticated, which the host then uses to connect the queues of the
 * controller again with TLS, like nvmet_auth_insert_psk() of the kernel.
 */
static void auth_insert_psk(struct nofuse_queue *ep)
{
	struct nofuse_queue_auth *auth = &ep->auth;
	size_t psk_len = nvme_dhchap_hash_len(auth->shash_id);
	uint8_t psk[64];
	unsigned char *tls_psk;
	char *identity;
	int ret;

	if (!psk_len || psk_len > sizeof(psk))
		return;
	ret = auth_generate_psk(auth, psk, psk_len);
	if (ret) {
		ctrl_err(ep, "failed to generate PSK, error %d", ret);
		return;
	}
	ret = nvme_derive_generated_tls_key(ep->ctrl->hostnqn,
					    ep->ctrl->subsys->nqn,
					    auth->shash_id, psk, psk_len,
					    &identity, &tls_psk);
	memset(psk, 0, sizeof(psk));
	if (ret) {
		ctrl_err(ep, "failed to derive TLS PSK, error %d", ret);
		return;
	}
	ctrl_info(ep, "generated TLS PSK '%s'", identity);
	add_generated_tls_psk(identity, ep->ctrl->hostnqn,
			      ep->ctrl->subsys->nqn, tls_psk, psk_len);
	memset(tls_psk, 0, psk_len);
	free(tls_psk);
	free(identity);
}

static uint8_t nvme_auth_reply(struct ep_qe *qe, void *d, uint32_t tl)
{
	struct nofuse_queue_auth *auth = &qe->ep->auth;
	struct nvmf_auth_dhchap_reply_data *data = d;
	uint16_t dhvlen;
	uint8_t *response;

	if (tl < sizeof(*data))
		return NVME_AUTH_DHCHAP_FAILURE_INCORRECT_PAYLOAD;

	dhvlen = le16toh(data->dhvlen);

	/* Validate that hl and dhvlen fit within the transfer length */
	if (sizeof(*data) + 2 * (size_t)data->hl + dhvlen > tl)
		return NVME_AUTH_DHCHAP_FAILURE_INCORRECT_PAYLOAD;

	ctrl_info(qe->ep, "data hl %d cvalid %d dhvlen %u",
		  data->hl, data->cvalid, dhvlen);

	if (dhvlen) {
		if (auth_ctrl_sesskey(qe->ep, data->rval + 2 * data->hl,
				      dhvlen) < 0)
			return NVME_AUTH_DHCHAP_FAILURE_DHGROUP_UNUSABLE;
	}

	response = xmalloc(data->hl);
	if (!response)
		return NVME_AUTH_DHCHAP_FAILURE_FAILED;

	if (!auth->host_key.len) {
		ctrl_err(qe->ep, "no host key");
		free(response);
		return NVME_AUTH_DHCHAP_FAILURE_FAILED;
	}
	if (auth_host_hash(qe->ep, response, data->hl) < 0) {
		ctrl_info(qe->ep, "host hash failed");
		free(response);
		return NVME_AUTH_DHCHAP_FAILURE_FAILED;
	}

	if (memcmp(data->rval, response, data->hl)) {
		ctrl_info(qe->ep, "host response mismatch");
#if 0
		ctrl_info(qe->ep, "rval %*ph\n",
			  data->hl, data->rval);
		ctrl_info(qe->ep, "response %*ph\n",
			  data->hl, response);
#endif
		free(response);
		return NVME_AUTH_DHCHAP_FAILURE_FAILED;
	}
	free(response);
	ctrl_info(qe->ep, "host authenticated");
	if (!data->cvalid && auth->sc_c != NVME_AUTH_SECP_NOSC) {
		ctrl_info(qe->ep, "no challenge for secure concatenation");
		return NVME_AUTH_DHCHAP_FAILURE_FAILED;
	}
	auth->dhchap_s2 = le32toh(data->seqnum);
	if (data->cvalid) {
		auth->dhchap_c2 = xmalloc(data->hl);
		if (!auth->dhchap_c2)
			return NVME_AUTH_DHCHAP_FAILURE_FAILED;
		memcpy(auth->dhchap_c2, data->rval + data->hl, data->hl);
		ctrl_info(qe->ep, "challenge %*ph\n",
			  data->hl, auth->dhchap_c2);
	}
	/*
	 * NVMe Base Spec 2.2 section 8.3.4.5.4: DH-HMAC-CHAP_Reply message
	 * Sequence Number (SEQNUM): [ .. ]
	 * The value 0h is used to indicate that bidirectional authentication
	 * is not performed, but a challenge value C2 is carried in order to
	 * generate a pre-shared key (PSK) for subsequent establishment of a
	 * secure channel.
	 */
	if (auth->dhchap_s2 == 0) {
		if (auth->sc_c != NVME_AUTH_SECP_NOSC)
			auth_insert_psk(qe->ep);
		qe->ep->authenticated = true;
		free(auth->dhchap_c2);
		auth->dhchap_c2 = NULL;
	} else if (!data->cvalid)
		qe->ep->authenticated = true;

	return 0;
}

static uint8_t auth_failure2(void *d)
{
	struct nvmf_auth_dhchap_failure_data *data = d;

	return data->rescode_exp;
}

static uint32_t auth_send_data_len(struct nvme_command *cmd)
{
	return le32toh(cmd->auth_send.tl);
}

int handle_auth_send(struct nofuse_queue *ep, struct ep_qe *qe,
		     struct nvme_command *cmd)
{
	uint8_t sgl_type = cmd->auth_send.dptr.sgl.type;
	uint32_t tl;
	int ret;

	if (cmd->auth_send.secp != NVME_AUTH_DHCHAP_PROTOCOL_IDENTIFIER)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;

	if (cmd->auth_send.spsp0 != 0x01)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	if (cmd->auth_send.spsp1 != 0x01)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;

	tl = auth_send_data_len(cmd);
	if (!tl)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	if (qe->data_len != tl) {
		ctrl_info(ep, "transfer length mismatch (%u)",tl);
		if (cmd->common.flags & NVME_CMD_SGL_ALL)
			return NVME_SC_SGL_INVALID_DATA;
		else
			return NVME_SC_INVALID_FIELD;
	}

	qe->opcode = nvme_fabrics_command;
	qe->fctype = nvme_fabrics_type_auth_send;
	qe->data_remaining = qe->data_len;

	if (sgl_type == NVME_SGL_FMT_OFFSET) {
		/* Inline data */
		ret = ep->ops->rma_read(ep, qe, qe->data, qe->data_addr,
					qe->data_len, qe->data_key,
					qe->data_mr);
		if (ret < 0) {
			ctrl_err(ep, "auth_send: tag %#x rma_read error %d",
				 qe->tag, ret);
			return ret;
		}
		return handle_auth_send_data(ep, qe);
	}
	if ((sgl_type & 0x0f) != NVME_SGL_FMT_TRANSPORT_A) {
		ctrl_err(ep, "dsm: invalid sgl type %x", sgl_type);
		return NVME_SC_SGL_INVALID_TYPE;
	}

	ret = qe->ns->ops->ns_prep_read(ep, qe);
	if (ret)
		ctrl_err(ep, "auth_send: prep_rma_read failed with error %d", ret);

	return ret;
}

int handle_auth_send_data(struct nofuse_queue *ep, struct ep_qe *qe)
{
	struct nofuse_queue_auth *auth = &ep->auth;
	struct nvmf_auth_dhchap_success2_data *data = qe->data;
	unsigned int dhchap_status;
	int ret = NVME_SC_SUCCESS;

	ctrl_info(ep, "type %d id %d step %x",
		  data->auth_type, data->auth_id,
		  auth->dhchap_step);
	if (data->auth_type != NVME_AUTH_COMMON_MESSAGES &&
	    data->auth_type != NVME_AUTH_DHCHAP_MESSAGES)
		goto done_failure1;
	if (data->auth_type == NVME_AUTH_COMMON_MESSAGES) {
		if (data->auth_id == NVME_AUTH_DHCHAP_MESSAGE_NEGOTIATE) {
			/* Restart negotiation */
			ctrl_info(ep, "reset negotiation");
			if (!ep->qid) {
				dhchap_status = setup_auth(ep, qe, true);
				if (dhchap_status) {
					ctrl_info(ep, "failed to setup re-authentication");
					auth->dhchap_status = dhchap_status;
					auth->dhchap_step =
						NVME_AUTH_DHCHAP_MESSAGE_FAILURE1;
					goto done;
				}
			}
			auth->dhchap_step =
				NVME_AUTH_DHCHAP_MESSAGE_NEGOTIATE;
		} else if (data->auth_id != auth->dhchap_step)
			goto done_failure1;
		/* Validate negotiation parameters */
		dhchap_status = auth_negotiate(ep, qe, data, qe->data_len);
		if (dhchap_status == 0)
			auth->dhchap_step =
				NVME_AUTH_DHCHAP_MESSAGE_CHALLENGE;
		else {
			auth->dhchap_step =
				NVME_AUTH_DHCHAP_MESSAGE_FAILURE1;
			auth->dhchap_status = dhchap_status;
		}
		goto done;
	}
	if (data->auth_id != auth->dhchap_step) {
		ctrl_info(ep, "step mismatch (%d != %d)",
			  data->auth_id, auth->dhchap_step);
		goto done_failure1;
	}
	if (le16toh(data->t_id) != auth->dhchap_tid) {
		ctrl_info(ep, "invalid transaction %d (expected %d)",
			  le16toh(data->t_id), auth->dhchap_tid);
		auth->dhchap_step =
			NVME_AUTH_DHCHAP_MESSAGE_FAILURE1;
		auth->dhchap_status =
			NVME_AUTH_DHCHAP_FAILURE_INCORRECT_PAYLOAD;
		goto done;
	}

	switch (data->auth_id) {
	case NVME_AUTH_DHCHAP_MESSAGE_REPLY:
		dhchap_status = nvme_auth_reply(qe, qe->data, qe->data_len);
		if (dhchap_status == 0)
			auth->dhchap_step =
				NVME_AUTH_DHCHAP_MESSAGE_SUCCESS1;
		else {
			auth->dhchap_step =
				NVME_AUTH_DHCHAP_MESSAGE_FAILURE1;
			auth->dhchap_status = dhchap_status;
		}
		goto done;
	case NVME_AUTH_DHCHAP_MESSAGE_SUCCESS2:
		if (auth->sc_c != NVME_AUTH_SECP_NOSC)
			auth_insert_psk(ep);
		ep->authenticated = true;
		ctrl_info(ep, "ctrl authenticated");
		goto done;
	case NVME_AUTH_DHCHAP_MESSAGE_FAILURE2:
		dhchap_status = auth_failure2(qe->data);
		if (dhchap_status) {
			ctrl_err(ep, "authentication failed (%d)",
				 dhchap_status);
			auth->dhchap_status = dhchap_status;
			ep->authenticated = false;
		}
		goto done;
	default:
		auth->dhchap_status =
			NVME_AUTH_DHCHAP_FAILURE_INCORRECT_MESSAGE;
		auth->dhchap_step =
			NVME_AUTH_DHCHAP_MESSAGE_FAILURE2;
		ep->authenticated = false;
		goto done;
	}
done_failure1:
	auth->dhchap_status = NVME_AUTH_DHCHAP_FAILURE_INCORRECT_MESSAGE;
	auth->dhchap_step = NVME_AUTH_DHCHAP_MESSAGE_FAILURE2;

done:
	ctrl_info(ep, "dhchap status %x step %x",
		  auth->dhchap_status, auth->dhchap_step);
	if (auth->dhchap_step != NVME_AUTH_DHCHAP_MESSAGE_SUCCESS2 &&
	    auth->dhchap_step != NVME_AUTH_DHCHAP_MESSAGE_FAILURE2) {
		ret = NVME_SC_SUCCESS;
		goto complete;
	}
	/* Final states, clear up variables */
	reset_auth(auth);
	if (auth->dhchap_step == NVME_AUTH_DHCHAP_MESSAGE_FAILURE2)
		ret = NVME_SC_SUCCESS;

complete:
	return ret;
}

static int auth_challenge(struct nofuse_queue *ep, struct ep_qe *qe)
{
	struct nofuse_queue_auth *auth = &ep->auth;
	struct nvmf_auth_dhchap_challenge_data *data = qe->data;
	size_t hash_len = nvme_dhchap_hash_len(auth->shash_id);
	int data_size = sizeof(*data) + hash_len;
	uint16_t dh_keysize = auth->dh_gid_size;

	if (dh_keysize)
		data_size += dh_keysize;
	if (qe->data_len < data_size) {
		ctrl_info(ep, "buffer too small (al %"PRIu64" need %d)",
			  qe->data_len, data_size);
		return NVME_AUTH_DHCHAP_FAILURE_FAILED;
	}
	qe->data_remaining = data_size;
	memset(data, 0, data_size);
	auth->dhchap_s1 = uatomic_add_return(&auth_seqnum, 1);
	data->auth_type = NVME_AUTH_DHCHAP_MESSAGES;
	data->auth_id = NVME_AUTH_DHCHAP_MESSAGE_CHALLENGE;
	data->t_id = htole16(auth->dhchap_tid);
	data->hashid = auth->shash_id;
	data->hl = hash_len;
	data->seqnum = htole32(auth->dhchap_s1);
	auth->dhchap_c1 = xmalloc(data->hl);
	if (!auth->dhchap_c1)
		return NVME_AUTH_DHCHAP_FAILURE_FAILED;
	get_random_bytes(auth->dhchap_c1, data->hl);
	memcpy(data->cval, auth->dhchap_c1, data->hl);
	if (auth->dh_gid) {
		int ret;

		data->dhgid = auth->dh_gid;
		data->dhvlen = htole16(dh_keysize);
		ret = auth_ctrl_exponential(auth, data->cval + data->hl,
					    dh_keysize);
		if (ret < 0) {
			ctrl_err(ep, "seq %d transaction %d "
				 "ctrl exponential failed with %d",
				 auth->dhchap_s1, auth->dhchap_tid, ret);
			return NVME_AUTH_DHCHAP_FAILURE_HASH_UNUSABLE;
		}

	}
	ctrl_info(ep, "seq %d transaction %d hl %d dhvlen %zu\n",
		  auth->dhchap_s1, auth->dhchap_tid,
		  data->hl, auth->dh_gid_size);
	return 0;
}

static int auth_success1(struct ep_qe *qe, void *d, int al)
{
	struct nvmf_auth_dhchap_success1_data *data = d;
	int hash_len = nvme_dhchap_hash_len(qe->ep->auth.shash_id);

	if (al < sizeof(*data))
		return NVME_AUTH_DHCHAP_FAILURE_HASH_UNUSABLE;
	memset(data, 0, sizeof(*data));
	data->auth_type = NVME_AUTH_DHCHAP_MESSAGES;
	data->auth_id = NVME_AUTH_DHCHAP_MESSAGE_SUCCESS1;
	data->t_id = htole16(qe->ep->auth.dhchap_tid);
	data->hl = hash_len;
	if (qe->ep->auth.dhchap_c2) {
		if (!qe->ep->auth.ctrl_key.len) {
			ctrl_err(qe->ep, "no ctrl key");
			return NVME_AUTH_DHCHAP_FAILURE_FAILED;
		}
		if (auth_ctrl_hash(qe->ep, data->rval, data->hl))
			return NVME_AUTH_DHCHAP_FAILURE_HASH_UNUSABLE;
		data->rvalid = 1;
		ctrl_info(qe->ep, "response %*ph\n",
			  data->hl, data->rval);
	}
	return 0;
}

static void auth_failure1(struct ep_qe *qe, void *d, int al)
{
	struct nvmf_auth_dhchap_failure_data *data = d;

	sd_assert(al >= sizeof(*data));
	data->auth_type = NVME_AUTH_COMMON_MESSAGES;
	data->auth_id = NVME_AUTH_DHCHAP_MESSAGE_FAILURE1;
	data->t_id = htole16(qe->ep->auth.dhchap_tid);
	data->rescode = NVME_AUTH_DHCHAP_FAILURE_REASON_FAILED;
	data->rescode_exp = qe->ep->auth.dhchap_status;
}

static uint32_t auth_receive_data_len(struct nofuse_queue_auth *auth,
				      struct nvme_command *cmd)
{
	uint32_t al = le32toh(cmd->auth_receive.al);
	uint32_t min_len;

	/*
	 * Reject too-short al before kmalloc(al), since the SUCCESS1 and
	 * FAILURE1/default builders write fixed response headers into it.
	 */
	switch (auth->dhchap_step) {
	case NVME_AUTH_DHCHAP_MESSAGE_CHALLENGE:
		return al;
	case NVME_AUTH_DHCHAP_MESSAGE_SUCCESS1:
		min_len = sizeof(struct nvmf_auth_dhchap_success1_data);
		if (auth->dhchap_c2)
			min_len += nvme_dhchap_hash_len(auth->shash_id);
		break;
	default:
		min_len = sizeof(struct nvmf_auth_dhchap_failure_data);
		break;
	}

	if (al < min_len)
		return 0;

	return al;
}

int handle_auth_receive(struct nofuse_queue *ep, struct ep_qe *qe,
			struct nvme_command *cmd)
{
	struct nofuse_queue_auth *auth = &ep->auth;
	uint32_t al;
	uint16_t status, ret = NVME_SC_SUCCESS;

	if (cmd->auth_receive.secp != NVME_AUTH_DHCHAP_PROTOCOL_IDENTIFIER)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	if (cmd->auth_receive.spsp0 != 0x01)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	if (cmd->auth_receive.spsp1 != 0x01)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	al = auth_receive_data_len(auth, cmd);
	if (!al)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	if (qe->data_len != al) {
		ctrl_info(ep, "transfer length mismatch (%u)", al);
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	}

	qe->opcode = nvme_fabrics_command;
	qe->fctype = nvme_fabrics_type_auth_receive;

	ctrl_info(qe->ep, "step %x", auth->dhchap_step);
	switch (auth->dhchap_step) {
	case NVME_AUTH_DHCHAP_MESSAGE_CHALLENGE:
		status = auth_challenge(qe->ep, qe);
		if (status) {
			auth->dhchap_status = status;
			ep->authenticated = false;
			auth_failure1(qe, qe->data, al);
			ctrl_err(qe->ep, "challenge status (%x)",
				auth->dhchap_status);
			break;
		}
		auth->dhchap_step = NVME_AUTH_DHCHAP_MESSAGE_REPLY;
		break;
	case NVME_AUTH_DHCHAP_MESSAGE_SUCCESS1:
		status = auth_success1(qe, qe->data, al);
		if (status) {
			auth->dhchap_status = status;
			ep->authenticated = false;
			auth_failure1(qe, qe->data, al);
			ctrl_err(qe->ep, "success1 status (%x)",
				auth->dhchap_status);
			break;
		}
		auth->dhchap_step = NVME_AUTH_DHCHAP_MESSAGE_SUCCESS2;
		break;
	case NVME_AUTH_DHCHAP_MESSAGE_FAILURE1:
		ep->authenticated = false;
		auth_failure1(qe, qe->data, al);
		ctrl_err(qe->ep, "failure1 (%x)", auth->dhchap_status);
		break;
	default:
		ctrl_err(qe->ep, "unhandled step (%d)",
			 auth->dhchap_step);
		auth->dhchap_step = NVME_AUTH_DHCHAP_MESSAGE_FAILURE1;
		auth->dhchap_status = NVME_AUTH_DHCHAP_FAILURE_FAILED;
		auth_failure1(qe, qe->data, al);
		break;
	}

	ret = ep->ops->rma_write(ep, qe, qe->data, qe->data_addr,
				 qe->data_len, qe->data_key, qe->data_mr);
	if (ret)
		ctrl_err(ep, "rma_write failed with %d", ret);
	return ret;
}
