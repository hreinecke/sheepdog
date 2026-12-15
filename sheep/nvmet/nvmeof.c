/* SPDX-License-Identifier: DUAL GPL-2.0/BSD */
/*
 * nvmeof.c
 * NVMe-over-fabrics command handling.
 *
 * Copyright (c) 2021 Hannes Reinecke <hare@suse.de>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <endian.h>
#include <sys/socket.h>
#include <arpa/inet.h>

#include "config.h"
#include "sheep_priv.h"
#include "nofuse.h"
#include "ops.h"
#include "nvme.h"
#include "firmware.h"

/*
 * Whether CC describes a configuration the controller supports: CAP only
 * advertises the NVM command set, with 4k pages, round robin arbitration,
 * and the NVM queue entry sizes for the I/O queues (which a discovery
 * controller doesn't have; like Linux, don't insist on them being zero).
 */
static bool cc_valid(struct nofuse_ctrl *ctrl, uint32_t cc)
{
	if (ctrl->subsys->type == NVME_NQN_NVM &&
	    (((cc >> NVME_CC_IOSQES_SHIFT) & 0xf) != NVME_NVM_IOSQES ||
	     ((cc >> NVME_CC_IOCQES_SHIFT) & 0xf) != NVME_NVM_IOCQES))
		return false;
	if (((cc >> NVME_CC_MPS_SHIFT) & 0xf) != 0 ||
	    (cc & (7 << NVME_CC_AMS_SHIFT)) != NVME_CC_AMS_RR ||
	    (cc & NVME_CC_CSS_MASK) != NVME_CC_CSS_NVM)
		return false;
	return true;
}

/*
 * Act on the transitions of CC.EN and CC.SHN only, as the Linux target does:
 * - EN 0->1 enables the controller (RDY, or CFS for a bad configuration);
 * - EN 1->0 is a Controller Level Reset: RDY cleared, SHST left alone;
 * - SHN 0->non-zero is a shutdown: RDY cleared, shutdown complete;
 * - SHN non-zero->0 clears the shutdown status again.
 * Nothing re-enables a controller after a shutdown but a reset (EN 1->0)
 * followed by EN 0->1, and nothing re-enables one which the target stopped
 * (see ctrl_stop()). Both shutdown and reset terminate the I/O queues;
 * the admin queue stays for the host to read CSTS.
 */
static void update_cc(struct nofuse_ctrl *ctrl, uint32_t new)
{
	uint32_t old;
	bool teardown = false;

	pthread_mutex_lock(&ctrl->ctrl_mutex);
	old = ctrl->cc;
	ctrl->cc = new;

	if ((new & NVME_CC_ENABLE) && !(old & NVME_CC_ENABLE) &&
	    !ctrl->quiesce_start) {
		if (cc_valid(ctrl, new))
			ctrl->csts |= NVME_CSTS_RDY;
		else
			ctrl->csts |= NVME_CSTS_CFS;
	}
	if (!(new & NVME_CC_ENABLE) && (old & NVME_CC_ENABLE)) {
		ctrl->csts &= ~(NVME_CSTS_RDY | NVME_CSTS_CFS);
		teardown = true;
	}
	if ((new & NVME_CC_SHN_MASK) && !(old & NVME_CC_SHN_MASK)) {
		ctrl->csts &= ~NVME_CSTS_RDY;
		ctrl->csts |= NVME_CSTS_SHST_CMPLT;
		teardown = true;
	}
	if (!(new & NVME_CC_SHN_MASK) && (old & NVME_CC_SHN_MASK))
		ctrl->csts &= ~NVME_CSTS_SHST_MASK;
	pthread_mutex_unlock(&ctrl->ctrl_mutex);

	if (teardown)
		disconnect_ctrl_io_queues(ctrl);
}

/*
 * Commands other than Fabrics commands need an enabled and ready controller,
 * as with nvmet_check_ctrl_status() of the Linux target. A host sending them
 * before enabling it, or after shutting it down or resetting it, gets a
 * Command Sequence Error. But when the target stopped the controller (see
 * ctrl_stop()), the commands still arriving until its queues are gone fail
 * with a path error, for the host to retry them on another path.
 */
static int check_ctrl_status(struct nofuse_queue *ep, struct nvme_command *cmd)
{
	struct nofuse_ctrl *ctrl = ep->ctrl;
	uint64_t cc, csts;

	if (!ctrl) {
		ctrl_err(ep, "cmd %#x before connect", cmd->common.opcode);
		return NVME_SC_CMD_SEQ_ERROR | NVME_SC_DNR;
	}
	/*
	 * Not under ctrl_mutex, for every I/O command: a command racing
	 * with a change of the state might go either way, as it would
	 * have when arriving a little earlier or later.
	 */
	if (uatomic_read(&ctrl->quiesce_start))
		return NVME_SC_CTRL_PATH_ERROR;
	cc = uatomic_read(&ctrl->cc);
	csts = uatomic_read(&ctrl->csts);
	if (!(cc & NVME_CC_ENABLE) || !(csts & NVME_CSTS_RDY)) {
		ctrl_err(ep, "cmd %#x while not ready, cc %"PRIx64" csts %"
			 PRIx64, cmd->common.opcode, cc, csts);
		return NVME_SC_CMD_SEQ_ERROR | NVME_SC_DNR;
	}
	return 0;
}

static int handle_property_set(struct nofuse_queue *ep, struct ep_qe *qe,
			       struct nvme_command *cmd)
{
	int ret = 0;
	const char *reg_str = "unknown";

	if (!ep->ctrl)
		return NVME_SC_CMD_SEQ_ERROR | NVME_SC_DNR;
	if (cmd->prop_set.offset == NVME_REG_CC) {
		reg_str = "cc";
		update_cc(ep->ctrl, (uint32_t)le64toh(cmd->prop_set.value));
	} else
		ret = NVME_SC_INVALID_FIELD;

	ctrl_info(ep, "nvme_fabrics_type_property_set %x (%s) = %llx, csts %"
		  PRIx64, cmd->prop_set.offset, reg_str,
		  cmd->prop_set.value, ep->ctrl->csts);

	return ret;
}

static int handle_property_get(struct nofuse_queue *ep, struct ep_qe *qe,
			       struct nvme_command *cmd)
{
	uint64_t value;
	const char *reg_str = "unknown";

	if (!ep->ctrl)
		return NVME_SC_CMD_SEQ_ERROR | NVME_SC_DNR;
	if (cmd->prop_get.offset == NVME_REG_CSTS) {
		reg_str = "csts";
		pthread_mutex_lock(&ep->ctrl->ctrl_mutex);
		value = ep->ctrl->csts;
		pthread_mutex_unlock(&ep->ctrl->ctrl_mutex);
	} else if (cmd->prop_get.offset == NVME_REG_CAP) {
		uint16_t mqes = (NVMF_SQ_DEPTH - 1);
		uint8_t rdy_timeout = 4; /* 2 seconds */
		uint8_t css = 1;

		reg_str = "cap";
		value = (uint64_t)(mqes) | (1 << 16) | \
			((uint64_t)rdy_timeout << 24) | ((uint64_t)css << 37);
	} else if (cmd->prop_get.offset == NVME_REG_CC) {
		reg_str = "cc";
		pthread_mutex_lock(&ep->ctrl->ctrl_mutex);
		value = ep->ctrl->cc;
		pthread_mutex_unlock(&ep->ctrl->ctrl_mutex);
	} else if (cmd->prop_get.offset == NVME_REG_VS) {
		reg_str = "vs";
		value = NOFUSE_NVME_VER;
	} else if (cmd->prop_get.offset == NVME_REG_CRTO) {
		reg_str = "crto";
		value = 0;
	} else {
		ctrl_info(ep, "%s: offset %x: N/I",
			  __func__, cmd->prop_get.offset);
		return NVME_SC_INVALID_FIELD;
	}

	ctrl_info(ep, "nvme_fabrics_type_property_get %x (%s): %"PRIx64,
		  cmd->prop_get.offset, reg_str, value);
	qe->resp.result.u64 = htole64(value);

	return 0;
}

#define NOFUSE_RESV_MASK_ALL \
	(1 << NVME_PR_NOTIFY_BIT_REG_PREEMPTED | \
	 1 << NVME_PR_NOTIFY_BIT_RESV_RELEASED | \
	 1 << NVME_PR_NOTIFY_BIT_RESV_PREEMPTED)

/* Whether 'nsid' is a namespace of the controller of 'ep' */
static bool valid_nsid(struct nofuse_queue *ep, uint32_t nsid)
{
	struct nofuse_namespace *ns;

	if (!nsid || nsid > MAX_NSID)
		return false;
	ns = lookup_namespace(ep->ctrl, nsid);
	if (!ns)
		return false;
	put_namespace(ns);
	return true;
}

/*
 * Reservation Notification Mask feature, of each namespace for the
 * controller (see raise_resv_aen()), or of all with NSID FFFFFFFFh
 */
static int set_resv_mask(struct nofuse_queue *ep, struct ep_qe *qe,
			 uint32_t nsid, uint32_t mask)
{
	struct nofuse_ctrl *ctrl = ep->ctrl;

	if (mask & ~NOFUSE_RESV_MASK_ALL)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	if (nsid != NVME_NSID_ALL && !valid_nsid(ep, nsid))
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	pthread_mutex_lock(&ctrl->ctrl_mutex);
	if (nsid == NVME_NSID_ALL)
		memset(ctrl->resv_mask, mask, sizeof(ctrl->resv_mask));
	else
		ctrl->resv_mask[nsid - 1] = mask;
	pthread_mutex_unlock(&ctrl->ctrl_mutex);
	qe->resp.result.u32 = htole32(mask);
	return 0;
}

/* The VDI of namespace 'nsid', 0 if there isn't one */
static uint32_t nsid_to_vid(struct nofuse_queue *ep, uint32_t nsid)
{
	struct nofuse_namespace *ns;
	uint32_t vid = 0;

	if (!nsid || nsid > MAX_NSID)
		return 0;
	ns = lookup_namespace(ep->ctrl, nsid);
	if (!ns)
		return 0;
	if (ns->registered)
		vid = ns->vid;
	put_namespace(ns);
	return vid;
}

/*
 * Reservation Persistence feature: whether the reservation of the namespace
 * persists through power loss (see sheep/resv.c), like the CPTPL field of a
 * Register sets it.  This blocks the admin queue for a cluster request.
 */
static int set_resv_persist(struct nofuse_queue *ep, uint32_t nsid,
			    uint32_t cdw11)
{
	uint32_t vid = nsid_to_vid(ep, nsid);
	struct sd_req req = { };
	int ret;

	if (!vid)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	req.resv.vid = vid;
	req.resv.op = SD_RESV_SET_PTPL;
	req.resv.action = cdw11 & 1;
	ret = vdi_resv_change(&req, ep->ctrl->hostid);
	if (ret != SD_RES_SUCCESS) {
		ctrl_err(ep, "nsid %u: failed to set PTPL to %u: %s", nsid,
			 cdw11 & 1, sd_strerror(ret));
		return sd_res_to_resv_status(ret);
	}
	ctrl_info(ep, "nsid %u: PTPL %u", nsid, cdw11 & 1);
	return 0;
}

/*
 * LBA Status Information Poll Interval, in 100 ms: there is nothing to
 * poll for, as no potentially unrecoverable LBAs are tracked (see
 * handle_get_lba_status()), so not too often.
 */
#define LBA_STATUS_LSIPI	600

/* The LBA Status Information Attributes of 'ctrl', in Dword 0 format */
static uint32_t lba_status_attrs(struct nofuse_ctrl *ctrl)
{
	uint16_t lsiri = ctrl->lba_status_lsiri_set ?
		ctrl->lba_status_lsiri : LBA_STATUS_LSIPI;

	return LBA_STATUS_LSIPI << 16 | lsiri;
}

static int handle_set_features(struct nofuse_queue *ep, struct ep_qe *qe,
			       struct nvme_command *cmd)
{
	uint32_t cdw10 = le32toh(cmd->common.cdw10);
	uint32_t cdw11 = le32toh(cmd->common.cdw11);
	int fid = (cdw10 & 0xff), ncqr, nsqr;
	int ret = 0;

	ctrl_info(ep,"nvme_fabrics_type_set_features cdw10 %x fid %x",
		  cdw10, fid);

	switch (fid) {
	case NVME_FEAT_NUM_QUEUES:
		ncqr = (cdw11 >> 16) & 0xffff;
		nsqr = cdw11 & 0xffff;
		if (ncqr < NVMF_NUM_QUEUES) {
			ep->ctrl->max_queues = ncqr + 1;
		}
		if (nsqr < NVMF_NUM_QUEUES) {
			ep->ctrl->max_queues = nsqr + 1;
		}
		ctrl_info(ep, "%s: setting %d queues (cdw11 %x)", __func__,
			  ep->ctrl->max_queues, cdw11);
		qe->resp.result.u32 = htole32((ep->ctrl->max_queues - 1) |
					      ((ep->ctrl->max_queues - 1) << 16));
		break;
	case NVME_FEAT_ASYNC_EVENT:
		ep->ctrl->aen_enabled = cdw11;
		break;
	case NVME_FEAT_KATO:
		/* cdw11 / kato is in msecs */
		ep->ctrl->kato = cdw11 / ep->kato_interval;
		break;
	case NVME_FEAT_RESV_MASK:
		ret = set_resv_mask(ep, qe, le32toh(cmd->common.nsid), cdw11);
		break;
	case NVME_FEAT_RESV_PERSIST:
		ret = set_resv_persist(ep, le32toh(cmd->common.nsid), cdw11);
		break;
	case NVME_FEAT_LBA_STS_ATTR:
		/* only the Report Interval, the Poll Interval is fixed */
		if (ep->ctrl->subsys->type != NVME_NQN_NVM)
			return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
		ep->ctrl->lba_status_lsiri = cdw11 & 0xffff;
		ep->ctrl->lba_status_lsiri_set = true;
		qe->resp.result.u32 = htole32(lba_status_attrs(ep->ctrl));
		break;
	default:
		ret = NVME_SC_FEATURE_NOT_CHANGEABLE | NVME_SC_DNR;
	}
	return ret;
}

static int handle_get_features(struct nofuse_queue *ep, struct ep_qe *qe,
			       struct nvme_command *cmd)
{
	uint32_t cdw10 = le32toh(cmd->common.cdw10);
	uint8_t fid = (cdw10 & 0xff);
	uint8_t sel = (cdw10 >> 8) & 0x7;
	uint32_t result = 0;

	ctrl_info(ep,"nvme_fabrics_type_get_features cdw10 %x fid %x sel %x",
		  cdw10, fid, sel);

	/* current, default, saved or supported capabilities */
	if (sel > 3)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;

	switch (fid) {
	case NVME_FEAT_ARBITRATION:
	case NVME_FEAT_POWER_MGMT:
	case NVME_FEAT_TEMP_THRESH:
	case NVME_FEAT_ERR_RECOVERY:
	case NVME_FEAT_IRQ_COALESCE:
	case NVME_FEAT_IRQ_CONFIG:
	case NVME_FEAT_WRITE_ATOMIC:
		/*
		 * Mandatory, but meaningless for a fabrics target: report
		 * all zeroes, neither saveable nor changeable, like Linux
		 * nvmet does.
		 */
		qe->resp.result.u32 = 0;
		return 0;
	case NVME_FEAT_VOLATILE_WC:
		/* only with a write cache, which is always enabled */
		if (ep->ctrl->subsys->type != NVME_NQN_NVM ||
		    !ep->ctrl->subsys->wce)
			return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
		qe->resp.result.u32 = htole32(sel == 3 ? 0 : 1);
		return 0;
	case NVME_FEAT_NUM_QUEUES:
		switch (sel) {
		case 0:
		case 2:
			result = (ep->ctrl->max_queues - 1) |
				((ep->ctrl->max_queues - 1) << 16);
			break;
		case 1:
			result = (NVMF_NUM_QUEUES - 1) |
				((NVMF_NUM_QUEUES - 1) << 16);
			break;
		case 3:
			/* changeable, not saveable */
			result = 4;
			break;
		default:
			break;
		}
		break;
	case NVME_FEAT_ASYNC_EVENT:
		switch (sel) {
		case 0:
		case 2:
			result = ep->ctrl->aen_enabled;
			break;
		case 1:
			result = NVME_AEN_CFG_NS_ATTR |	  \
				NVME_AEN_CFG_ANA_CHANGE | \
				NVME_AEN_CFG_DISC_CHANGE;
			break;
		case 3:
			/* changeable, not saveable */
			result = 4;
			break;
		default:
			break;
		}
		break;
	case NVME_FEAT_KATO:
		switch (sel) {
		case 0:
		case 2:
			result = ep->ctrl->kato * ep->kato_interval;
			break;
		case 1:
			result = RETRY_COUNT * ep->kato_interval;
			break;
		case 3:
			/* changeable, not saveable */
			result = 4;
			break;
		default:
			break;
		}
		break;
	case NVME_FEAT_LBA_STS_ATTR:
		if (ep->ctrl->subsys->type != NVME_NQN_NVM)
			return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
		switch (sel) {
		case 0:
		case 2:
			result = lba_status_attrs(ep->ctrl);
			break;
		case 1:
			result = LBA_STATUS_LSIPI << 16 | LBA_STATUS_LSIPI;
			break;
		case 3:
			/* changeable, not saveable */
			result = 4;
			break;
		}
		break;
	case NVME_FEAT_RESV_MASK: {
		uint32_t nsid = le32toh(cmd->common.nsid);

		if (!valid_nsid(ep, nsid))
			return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
		/* saveable no, namespace specific and changeable yes */
		if (sel == 3)
			result = 6;
		else if (sel != 1) {
			pthread_mutex_lock(&ep->ctrl->ctrl_mutex);
			result = ep->ctrl->resv_mask[nsid - 1];
			pthread_mutex_unlock(&ep->ctrl->ctrl_mutex);
		}
		qe->resp.result.u32 = htole32(result);
		return 0;
	}
	case NVME_FEAT_RESV_PERSIST: {
		uint32_t vid = nsid_to_vid(ep, le32toh(cmd->common.nsid));
		struct vdi_resv_state rs;

		if (!vid)
			return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
		/* saveable no, namespace specific and changeable yes */
		if (sel == 3)
			result = 6;
		else if (sel != 1) {
			if (vdi_resv_load(vid) != SD_RES_SUCCESS ||
			    vdi_resv_get(vid, &rs) != SD_RES_SUCCESS)
				return NVME_SC_NS_NOT_READY;
			result = rs.ptpl;
		}
		qe->resp.result.u32 = htole32(result);
		return 0;
	}
	default:
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	}
	qe->resp.result.u32 = htole32(result);
	return 0;
}

static int handle_connect(struct nofuse_queue *ep, struct ep_qe *qe,
			  struct nvme_command *cmd)
{
	struct nvmf_connect_data *connect = qe->data;
	uint16_t sqsize;
	uint16_t cntlid, qid;
	uint32_t kato;
	int ret;

	qid = le16toh(cmd->connect.qid);
	sqsize = le16toh(cmd->connect.sqsize);
	kato = le32toh(cmd->connect.kato);
	if (qe->data_len < sizeof(struct nvmf_connect_data)) {
		ctrl_err(ep, "connect data truncated");
		return NVME_SC_INTERNAL;
	}
	ctrl_info(ep, "nvme_fabrics_connect qid %u sqsize %u kato %u len %lu",
		  qid, sqsize, kato, qe->data_len);

	ret = ep->ops->rma_read(ep, qe, connect, qe->data_addr,
				qe->data_len, qe->data_key, qe->data_mr);

	cntlid = le16toh(connect->cntlid);

	if (qid == 0 && cntlid != 0xFFFF) {
		ctrl_err(ep, "bad controller id %x, expecting %x",
			 cntlid, 0xffff);
		return NVME_SC_CONNECT_INVALID_PARAM;
	}
	if (!sqsize || sqsize >= NVMF_SQ_DEPTH) {
		ctrl_err(ep, "ctrl %d qid %d invalid sqsize %u",
			 cntlid, qid, sqsize);
		return NVME_SC_CONNECT_INVALID_PARAM;
	}
	if (ep->ctrl) {
		ctrl_err(ep, "ctrl %d qid %d already connected",
			  ep->ctrl->cntlid, qid);
		return NVME_SC_CONNECT_CTRL_BUSY;
	}
	/*
	 * The node is being reset, which resets all controllers (see
	 * nvmet_reset_ctrls()): without DNR, the host connects again later.
	 */
	if (uatomic_read(&sys->nr_drain_waiters) > 0) {
		ctrl_info(ep, "ctrl %d qid %d: node is being reset",
			  cntlid, qid);
		return NVME_SC_CONNECT_CTRL_BUSY;
	}
	/* The cluster is being formatted, see nvmet_connect_status() */
	ret = nvmet_connect_status();
	if (ret & NVME_SC_DNR) {
		ctrl_err(ep, "ctrl %d qid %d: subsystem reset did not finish",
			 cntlid, qid);
		return ret;
	} else if (ret) {
		ctrl_info(ep, "ctrl %d qid %d: subsystems are being reset",
			  cntlid, qid);
		return ret;
	}
	/*
	 * SQSIZE is a 0's based value (actual queue depth is sqsize + 1,
	 * same convention the host side uses to fill it in): ep->qsize,
	 * and everything that bounds-checks a qe's fixed ep->qes[] index
	 * against it (e.g. rdma_prep_rma_read()'s ttag check), wants the
	 * real entry count, not the raw wire value -- using sqsize
	 * directly here made the last qe (tag sqsize) look out of range
	 * and get rejected as an "invalid ttag" once the host actually
	 * used the full negotiated queue depth.
	 */
	if (qid == 0 && (uint32_t)sqsize + 1 > NVMF_AQ_DEPTH)
		ep->qsize = NVMF_AQ_DEPTH;
	else
		ep->qsize = sqsize + 1;

	ep->qid = qid;

	ret = connect_queue(ep, cntlid, connect->hostnqn, connect->subsysnqn);
	if (!ret) {
		uint32_t res = ep->ctrl->cntlid;

		ctrl_info(ep, "connected");
		if (qid == 0) {
			memcpy(ep->ctrl->hostid, connect->hostid,
			       sizeof(ep->ctrl->hostid));
			ep->ctrl->kato = kato / ep->kato_interval;
			/*
			 * Like a kernel target, don't ask for authentication
			 * on a queue secured with TLS, eg with the PSK secure
			 * concatenation generated.
			 */
			if ((ep->ctrl->host_key || ep->ctrl->ctrl_key) &&
			    !ep->tls_started)
				res |= NVME_CONNECT_AUTHREQ_ATR;
		}
		qe->resp.result.u32 = htole32(res);
	} else {
		if (ret == -ENOENT) {
			ctrl_err(ep, "bad controller id %x for queue %d",
				 cntlid, qid);
			ret = NVME_SC_CONNECT_INVALID_PARAM;
		} else if (ret == -EPERM)
			ret = NVME_SC_CONNECT_INVALID_HOST;
		else
			ret = NVME_SC_INTERNAL;
	}
	return ret;
}

static int handle_identify_ctrl(struct nofuse_queue *ep,
				uint8_t *id_buf, size_t len)
{
	struct nvme_id_ctrl id;
	uint32_t oui;

	memset(&id, 0, sizeof(id));

	memcpy(id.fr, firmware_rev, sizeof(id.fr));
	memset(id.mn, ' ', sizeof(id.mn));
	memset(id.sn, ' ', sizeof(id.sn));

	/*
	 * MDTS is (2^mdts) * (2^(12+CAP.MPSMIN)) bytes; MPSMIN is 0, so with
	 * mdts=4 this advertises NVMF_MDTS_SIZE (64K), matching the size of
	 * the per-qe data buffer the RDMA transport pre-allocates.
	 */
	id.mdts = 4;
	id.cmic = NVME_CTRL_CMIC_MULTI_PORT | NVME_CTRL_CMIC_MULTI_CTRL;
	if (ep->ctrl->subsys->type == NVME_NQN_NVM)
		id.cmic |= NVME_CTRL_CMIC_ANA;
	id.cntlid = htole16(ep->ctrl->cntlid);
	/* one firmware slot, slot 1, which is read-only */
	id.frmw = (1 << 1) | (1 << 0);
	/* the Commands Supported and Effects and the extended log pages */
	id.lpa = (1 << 1) | (1 << 2);
	id.sgls = htole32(1 << 0) | htole32(1 << 2) | htole32(1 << 20);
	id.kas = ep->kato_interval / 100; /* KAS is in units of 100 msecs */
	id.ctratt = htole32(NVME_CTRL_ATTR_HID_128_BIT |
			    NVME_CTRL_ATTR_TBKAS);
	/*
	 * IOCCSZ is the I/O command capsule size in 16 byte units, ie the
	 * SQE plus whatever in-capsule data the host may send along.
	 * TCP reads in-capsule data straight from the stream into a
	 * per-command buffer, so allow NVMF_TCP_INLINE_DATA_SIZE there:
	 * otherwise every write needs an R2T round trip before the host
	 * may send its data. The RDMA receive buffers are not sized for
	 * that, so RDMA keeps the minimal capsule.
	 */
	if (ep->trtype == NVMF_TRTYPE_TCP)
		id.ioccsz = htole32((sizeof(struct nvme_command) +
				     NVMF_TCP_INLINE_DATA_SIZE) / 16);
	else
		id.ioccsz = NVME_NVM_IOSQES;
	id.iorcsz = NVME_NVM_IOCQES;
	if (ep->ctrl->subsys->type == NVME_NQN_NVM) {
		/*
		 * LBA Status Information Alert notices: required for Get LBA
		 * Status with the Action Types 10h and 11h (GLSS), though
		 * never sent, as there are no tracked LBAs
		 */
		id.oaes = htole32(NVME_AEN_CFG_NS_ATTR |
				  NVME_AEN_CFG_ANA_CHANGE |
				  NVME_AEN_CFG_LBA_STATUS);
		/*
		 * Format NVM, per namespace (FNA 0), User Data Erase but
		 * no Cryptographic Erase, see handle_format(); Get LBA
		 * Status, see handle_get_lba_status()
		 */
		id.oacs = htole16(NVME_CTRL_OACS_FORMAT | NVME_CTRL_OACS_GLSS);
		/* Announce write cache settings */
		if (ep->ctrl->subsys->wce)
			id.vwc = NVME_CTRL_VWC_PRESENT;
	} else
		id.oaes = htole32(NVME_AEN_CFG_DISC_CHANGE);
	id.oncs = htole16(NVME_CTRL_ONCS_DSM | NVME_CTRL_ONCS_WRITE_ZEROES |
			  NVME_CTRL_ONCS_RESERVATIONS);
	id.acl = 3;
	id.aerl = NVME_NR_AEN_COMMANDS - 1;
	/*
	 * NN is the highest valid NSID, not the number of namespaces, and
	 * hosts size their ANA log buffer for MNAN namespaces when they set
	 * up the controller, so neither may change with the namespaces;
	 * register_namespace() refuses NSIDs above MAX_NSID.
	 */
	id.nn = htole32(MAX_NSID);
	id.mnan = htole32(MAX_NSID);
	id.sqes = (0x6 << 4) | 0x6;
	id.cqes = (0x4 << 4) | 0x4;
	oui = htole32(NOFUSE_OUI);
	memcpy(id.ieee, &oui, sizeof(id.ieee));
	subsys_nqn(ep->ctrl->subsys, id.subnqn, sizeof(id.subnqn));
	strcpy(id.fr, firmware_rev);
	strcpy(id.mn, "sheepdog");
	sprintf(id.sn, "SHEEPDOG%06X", ep->ctrl->subsys->id);
	if (ep->ctrl->subsys->type == NVME_NQN_NVM)
		id.cntrltype = NVME_CTRL_CNTRLTYPE_IO;
	else
		id.cntrltype = NVME_CTRL_CNTRLTYPE_DISC;
	id.ver = htole32(NOFUSE_NVME_VER);

	/*
	 * Identify Controller is only ever answered on the admin queue, so
	 * ep->qsize here is the admin queue's depth (NVMF_AQ_DEPTH), not the
	 * controller's actual limit -- reporting it as maxcmd makes the host
	 * clamp every I/O queue's sqsize down to the admin queue's much
	 * smaller depth. Report the real per-queue command limit instead.
	 */
	id.maxcmd = htole16(NVMF_SQ_DEPTH);

	if (ep->ctrl->subsys->type == NVME_NQN_NVM) {
		/* Report support for optimized, non-optimzed, and change */
		id.anacap = (1 << 0) | (1 << 1) | (1 << 4);
		id.anatt = 10;
		id.anagrpmax = htole32(MAX_ANAGRPID);
		id.nanagrpid = htole32(MAX_ANAGRPID);
		id.cqt = htole16(nvmet_cqt());
	}
	if (len > sizeof(id))
		len = sizeof(id);

	memcpy(id_buf, &id, len);

	return len;
}

/*
 * I/O Command Set specific Identify Controller data structure for the
 * NVM command set (CNS 06h, CSI 0). This is a *different* data
 * structure than the plain Identify Controller response, sized and
 * laid out to put VSL/WZSL/WUSL/DMRL/DMRSL/DMSL at fixed offsets --
 * returning nvme_id_ctrl here instead would hand back the wrong bytes.
 */
static int handle_identify_ctrl_nvm(struct nofuse_queue *ep,
				    uint8_t *id_buf, size_t len)
{
	struct nvme_id_ctrl_nvm id;

	memset(&id, 0, sizeof(id));

	/*
	 * DMRL is a direct (not 0's based) range count; 255 is the
	 * largest an 8-bit field can hold, and ns_discard_ranges() imposes
	 * no smaller restriction.
	 *
	 * DMRSL is in logical blocks. Only whole objects get discarded
	 * (ns_discard_ranges()), the partial ones at either end of a range
	 * get zeroes written instead. But one object's worth is not enough:
	 * hosts needn't align ranges to objects -- Linux ignores NPDG/NPDA
	 * and splits discards into DMRSL-sized pieces at arbitrary block
	 * boundaries, so with a one-object limit nearly every piece
	 * straddles two objects, and gets zeroed instead of removed. Allow
	 * DSM_MAX_OBJECTS objects per range instead: a large discard then
	 * only zeroes the partial objects at the ends of each piece. Not
	 * unlimited, as the objects of a range are removed one by one,
	 * with the synchronous backend (vdi.c) while the queue thread
	 * blocks on the discard.
	 *
	 * This is a per-controller (not per-namespace) response, while the
	 * namespaces can have different LBA sizes (see handle_format()), so
	 * it is in the largest one: that keeps a range within
	 * DSM_MAX_OBJECTS objects whatever the LBA size, at the price of
	 * smaller ranges with the smaller ones.
	 */
	id.dmrl = 255;
	id.dmrsl = htole32((uint64_t)DSM_MAX_OBJECTS * SD_DATA_OBJ_SIZE >>
			   NVME_MAX_BLOCK_SHIFT);
	/*
	 * WZSL, in units of the minimum memory page size (4K), as a power
	 * of two: Write Zeroes deallocates like DSM (see
	 * handle_write_zeroes()), so allow DSM_MAX_OBJECTS objects as for
	 * a DSM range. Without it Linux limits Write Zeroes to MDTS, and
	 * would only zero parts of objects instead of removing them.
	 */
	id.wzsl = __builtin_ctzll((uint64_t)DSM_MAX_OBJECTS *
				  SD_DATA_OBJ_SIZE) - 12;

	if (len > sizeof(id))
		len = sizeof(id);

	memcpy(id_buf, &id, len);

	return len;
}

/*
 * The handlers of the per-namespace identify commands and the namespace
 * lists return the length of the data, or the negated NVMe status they fail
 * with, see handle_identify().
 */
static int handle_identify_ns(struct nofuse_queue *ep, uint32_t nsid,
			      uint8_t *id_buf, uint64_t len)
{
	struct nofuse_namespace *ns;
	struct nvme_id_ns id;
	uint64_t eui64, nguid;

	if (nsid == 0 || nsid > MAX_NSID)
		return -(NVME_SC_INVALID_NS | NVME_SC_DNR);

	memset(&id, 0, sizeof(id));
	ns = lookup_namespace(ep->ctrl, nsid);
	if (!ns) {
		/*
		 * An inactive NSID: all zeroes, which the host takes for a
		 * namespace which isn't there (NCAP 0), like on a kernel
		 * target.
		 */
		goto out;
	}
	if (!ns->registered) {
		put_namespace(ns);
		return -NVME_SC_NS_NOT_READY;
	}

	/*
	 * A namespace with a UUID is identified by it alone, like on a
	 * kernel target.  The NGUID and EUI64 derive from the ACL and the
	 * VDI ids, which change when the subsystem or the namespace VDI is
	 * created again; with the same NSID and UUID but another NGUID, the
	 * hosts would drop the namespace as 'identifiers changed'.
	 */
	if (uuid_is_null(ns->uuid)) {
		nguid = (uint64_t)ns->subsys_id << 32 | NOFUSE_OUI;
		memcpy(&id.nguid[0], &nguid, sizeof(nguid));
		nguid = vid_to_vdi_oid(ns->vid);
		memcpy(&id.nguid[8], &nguid, sizeof(nguid));
		eui64 = htole64((uint64_t)NOFUSE_OUI << 32 | ns->vid);
		memcpy(&id.eui64, &eui64, sizeof(id.eui64));
	}

	id.nsze = (uint64_t)ns->size / ns->blksize;
	id.ncap = id.nsze;
	/* NLBAF is 0's based; the current one goes to FLBAS */
	id.nlbaf = NVME_NR_LBAF - 1;
	id.flbas = nvme_lbaf_index(__builtin_ctz(ns->blksize));
	if (ns->ana_grpid > 0) {
		id.nmic = 1;
		id.anagrpid = ns->ana_grpid;
	}
	/*
	 * lbaf[].ds is the LBA size as a power-of-2 exponent; the one of
	 * FLBAS must match ns->blksize, the unit id.nsze above was computed
	 * in, or the host derives the wrong device capacity.  RP: the
	 * default is the best, see NVME_BLOCK_SIZE.
	 */
	for (int i = 0; i < (int)NVME_NR_LBAF; i++) {
		id.lbaf[i].ds = nvme_lbaf_shift[i];
		if (nvme_lbaf_shift[i] != NVME_BLOCK_SHIFT)
			id.lbaf[i].rp = 1;
	}
	if (ns->readonly)
		id.nsattr = 1;
	/* see sheep/resv.c */
	id.rescap = NVME_PR_SUPPORT_PTPL |
		NVME_PR_SUPPORT_WRITE_EXCLUSIVE |
		NVME_PR_SUPPORT_EXCLUSIVE_ACCESS |
		NVME_PR_SUPPORT_WRITE_EXCLUSIVE_REG_ONLY |
		NVME_PR_SUPPORT_EXCLUSIVE_ACCESS_REG_ONLY |
		NVME_PR_SUPPORT_WRITE_EXCLUSIVE_ALL_REGS |
		NVME_PR_SUPPORT_EXCLUSIVE_ACCESS_ALL_REGS |
		NVME_PR_SUPPORT_IEKEY_VER_1_3_DEF;

	/*
	 * The namespace is backed by sheepdog data objects, which only get
	 * removed when a deallocate covers them completely (partial ones are
	 * zeroed, see ns_discard_ranges()), so advertise that granularity as
	 * the preferred deallocate unit. Linux ignores it, but other hosts
	 * may not. NPDG/NPDA are 0's based, in logical blocks.
	 */
	id.nsfeat |= NVME_NS_FEAT_THIN | NVME_NS_FEAT_IO_OPT;
	id.npdg = htole16(SD_DATA_OBJ_SIZE / ns->blksize - 1);
	id.npda = id.npdg;
	id.nows = htole16(SD_DATA_OBJ_SIZE / ns->blksize);
	id.noiob = id.nows;

	/*
	 * Deallocated logical blocks read back as all-zero: removed objects
	 * read as zero, and ns_discard_ranges() zeroes partial ones.
	 */
	id.dlfeat = 0x1;
	put_namespace(ns);
out:
	if (len > sizeof(id))
		len = sizeof(id);

	memcpy(id_buf, &id, len);

	return len;
}

static int handle_identify_ns_active_list(struct nofuse_queue *ep,
					  uint32_t nsid,
					  uint8_t *id_buf, size_t len)
{
	int ret;

	/* see the NVMe Base Specification, CNS 02h and 10h */
	if (nsid == 0xfffffffe || nsid == NVME_NSID_ALL)
		return -(NVME_SC_INVALID_NS | NVME_SC_DNR);

	memset(id_buf, 0, len);
	ret = identify_active_ns(ep->ctrl->subsys, nsid,
				 (char *)id_buf, len, true);
	if (ret < 0)
		return ret;

	return len;
}

static int handle_identify_ns_present_list(struct nofuse_queue *ep,
					   uint32_t nsid,
					   uint8_t *id_buf, size_t len)
{
	int ret;

	/* see the NVMe Base Specification, CNS 02h and 10h */
	if (nsid == 0xfffffffe || nsid == NVME_NSID_ALL)
		return -(NVME_SC_INVALID_NS | NVME_SC_DNR);

	memset(id_buf, 0, len);
	ret = identify_active_ns(ep->ctrl->subsys, nsid,
				 (char *)id_buf, len, false);
	if (ret < 0)
		return ret;

	return len;
}

static int __handle_identify_ns_desc_list(struct nofuse_queue *ep,
					  struct nofuse_namespace *ns,
					  uint8_t *desc_list, size_t len)
{
	int desc_len = len;
	struct nvme_ns_id_desc *desc;
	uint64_t nguid;

	memset(desc_list, 0, len);

	if (desc_len < sizeof(*desc) + NVME_NIDT_UUID_LEN)
		return -(NVME_SC_INVALID_FIELD | NVME_SC_DNR);
	desc = (struct nvme_ns_id_desc *)desc_list;
	desc->nidt = NVME_NIDT_UUID;
        desc->nidl = NVME_NIDT_UUID_LEN;
	desc_list += sizeof(*desc);
	desc_len -= sizeof(*desc);
	memcpy(desc_list, ns->uuid, desc->nidl);
	desc_list += desc->nidl;
	desc_len -= desc->nidl;

	/* see handle_identify_ns() */
	if (!uuid_is_null(ns->uuid))
		goto done;

	if (desc_len < sizeof(*desc) + NVME_NIDT_NGUID_LEN) {
		ctrl_info(ep, "no space for nguid");
		goto parse_eui64;
	}
	desc = (struct nvme_ns_id_desc *)desc_list;
	desc->nidt = NVME_NIDT_NGUID;
	desc->nidl = NVME_NIDT_NGUID_LEN;
	desc_list += sizeof(*desc);
	desc_len -= sizeof(*desc);
	nguid = (uint64_t)ns->subsys->id << 32 | NOFUSE_OUI;
	memcpy(desc_list, &nguid, sizeof(nguid));
	desc_list += sizeof(nguid);
	nguid = vid_to_vdi_oid(ns->vid);
	memcpy(desc_list, &nguid, sizeof(nguid));
	desc_list += sizeof(nguid);
	desc_len -= desc->nidl;

parse_eui64:
	if (desc_len < sizeof(*desc) + NVME_NIDT_EUI64_LEN) {
		ctrl_info(ep, "no space for eu64");
		goto done;
	}
	desc = (struct nvme_ns_id_desc *)desc_list;
	desc->nidt = NVME_NIDT_EUI64;
	desc->nidl = NVME_NIDT_EUI64_LEN;
	desc_list += sizeof(*desc);
	desc_len -= sizeof(*desc);
	nguid = htole64((uint64_t)NOFUSE_OUI << 32 | ns->vid);
	memcpy(desc_list, &nguid, sizeof(nguid));
	desc_list += desc->nidl;
	desc_len -= desc->nidl;

 done:
	if (desc_len < sizeof(*desc) + NVME_NIDT_CSI_LEN)
		return len;

	desc = (struct nvme_ns_id_desc *)desc_list;
	desc->nidt = NVME_NIDT_CSI;
	desc->nidl = NVME_NIDT_CSI_LEN;
	desc_list += sizeof(*desc);
	desc_len -= sizeof(*desc);
	desc_list[0] = 0;
	desc_list += desc->nidl;
	desc_len -= desc->nidl;

	return len;
}

static int handle_identify_ns_desc_list(struct nofuse_queue *ep, uint32_t nsid,
					uint8_t *desc_list, size_t len)
{
	struct nofuse_namespace *ns;
	int ret;

	ns = lookup_namespace(ep->ctrl, nsid);
	if (!ns)
		return -(NVME_SC_INVALID_NS | NVME_SC_DNR);
	if (ns->registered)
		ret = __handle_identify_ns_desc_list(ep, ns, desc_list, len);
	else
		ret = -NVME_SC_NS_NOT_READY;
	put_namespace(ns);
	return ret;
}

static int handle_identify_cs_indep_ns(struct nofuse_queue *ep,
				       uint32_t nsid,
				       uint8_t *id_buf, uint64_t len)
{
	struct nofuse_namespace *ns;
	struct nvme_id_ns_cs_indep id;

	ns = lookup_namespace(ep->ctrl, nsid);
	if (!ns)
		return -(NVME_SC_INVALID_NS | NVME_SC_DNR);
	if (!ns->registered) {
		put_namespace(ns);
		return -NVME_SC_NS_NOT_READY;
	}

	memset(&id, 0, sizeof(id));
	if (ep->ctrl->subsys->recycle_vid)
		id.nsfeat |= NVME_NS_FEAT_UIDREUSE;
	/* It is a shared namespace */
	id.nmic = (1 << 0);
	id.anagrpid = ns->ana_grpid;
	if (ns->readonly)
		id.nsattr = (1 << 0);
	if (ns->enabled)
		id.nstat = (1 << 0);
	put_namespace(ns);
	if (len > sizeof(id))
		len = sizeof(id);

	memcpy(id_buf, &id, len);

	return len;
}

/*
 * The I/O Command Set specific Identify Namespace data structure of the NVM
 * command set (CNS 05h, CSI 00h): the namespaces have no protection
 * information, storage tags or extended LBA formats, so it is all zero but
 * for the Tracked LBA Allocation Granularity of Get LBA Status.
 */
static int handle_identify_ns_nvm(struct nofuse_queue *ep, uint32_t nsid,
				  uint8_t *id_buf, uint64_t len)
{
	struct nofuse_namespace *ns;
	struct nvme_id_ns_nvm id;

	ns = lookup_namespace(ep->ctrl, nsid);
	if (!ns)
		return -(NVME_SC_INVALID_NS | NVME_SC_DNR);
	if (!ns->registered) {
		put_namespace(ns);
		return -NVME_SC_NS_NOT_READY;
	}

	memset(&id, 0, sizeof(id));
	/* Get LBA Status reports allocated LBAs per data object */
	id.tlbaag = htole32(SD_DATA_OBJ_SIZE / ns->blksize);
	put_namespace(ns);
	if (len > sizeof(id))
		len = sizeof(id);
	memcpy(id_buf, &id, len);

	return len;
}

static int handle_identify(struct nofuse_queue *ep, struct ep_qe *qe,
			   struct nvme_command *cmd)
{
	uint8_t cns = cmd->identify.cns;
	uint8_t csi = cmd->identify.csi;
	uint32_t nsid = le32toh(cmd->identify.nsid);
	uint16_t cid = cmd->identify.command_id;
	int ret, id_len;

	ctrl_info(ep, "cid %#x nvme_fabrics_identify cns %d len %"PRIu64,
		  cid, cns, qe->data_len);

	switch (cns) {
	case NVME_ID_CNS_NS:
		id_len = handle_identify_ns(ep, nsid, qe->data, qe->data_len);
		break;
	case NVME_ID_CNS_CTRL:
		id_len = handle_identify_ctrl(ep, qe->data, qe->data_len);
		if (id_len < 0) {
			return NVME_SC_INTERNAL;
		}
		break;
	case NVME_ID_CNS_NS_ACTIVE_LIST:
		id_len = handle_identify_ns_active_list(ep, nsid,
							qe->data,
							qe->data_len);
		break;
	case NVME_ID_CNS_NS_DESC_LIST:
		id_len = handle_identify_ns_desc_list(ep, nsid,
						      qe->data, qe->data_len);
		break;
	case NVME_ID_CNS_CS_NS:
		if (csi == 0) {
			id_len = handle_identify_ns_nvm(ep, nsid, qe->data,
							qe->data_len);
			break;
		}
		ctrl_err(ep, "unsupported identify ns csi %u", csi);
		return NVME_SC_BAD_ATTRIBUTES | NVME_SC_DNR;
	case NVME_ID_CNS_CS_CTRL:
		if (csi == 0) {
			id_len = handle_identify_ctrl_nvm(ep, qe->data,
							  qe->data_len);
			if (id_len < 0)
				return NVME_SC_INTERNAL;
			break;
		}
		ctrl_err(ep, "unsupported identify ctrl csi %u", csi);
		return NVME_SC_BAD_ATTRIBUTES | NVME_SC_DNR;
	case NVME_ID_CNS_NS_ACTIVE_LIST_CS:
		if (csi == 0) {
			id_len = handle_identify_ns_active_list(ep, nsid,
								qe->data,
								qe->data_len);
			break;
		}
		ctrl_err(ep, "unsupported identify ctrl csi %u", csi);
		return NVME_SC_BAD_ATTRIBUTES | NVME_SC_DNR;
	case NVME_ID_CNS_NS_CS_INDEP:
		id_len = handle_identify_cs_indep_ns(ep, nsid,
						     qe->data, qe->data_len);
		break;
	case NVME_ID_CNS_NS_PRESENT_LIST:
		id_len = handle_identify_ns_present_list(ep, nsid,
							 qe->data,
							 qe->data_len);
		break;
	default:
		ctrl_err(ep, "unexpected identify command cns %u", cns);
		return NVME_SC_BAD_ATTRIBUTES | NVME_SC_DNR;
	}

	/* see handle_identify_ns() */
	if (id_len < 0)
		return -id_len;

	if (id_len > qe->data_len) {
		ctrl_err(ep, "buffer truncated");
		id_len = qe->data_len;
	}

	qe->data_pos = 0;
	ret = ep->ops->rma_write(ep, qe, qe->data, qe->data_addr, id_len,
				 qe->data_key, qe->data_mr);
	if (ret)
		ctrl_err(ep, "rma_write failed with %d", ret);
	return ret;
}

static int format_disc_log(struct nofuse_queue *ep,
			   void *data, off_t data_offset, size_t data_len)
{
	int len, log_len, genctr, num_recs = 0;
	uint8_t *log_buf;
	struct nvmf_disc_rsp_page_hdr *log_hdr;
	struct nvmf_disc_rsp_page_entry *log_ptr;

retry:
	genctr = nofuse_genctr();
	len = format_host_disc_log(ep->ctrl->hostnqn, NULL, 0);
	if (len < 0) {
		ctrl_err(ep, "error formatting discovery log page");
		return len;
	}
	num_recs = len / sizeof(struct nvmf_disc_rsp_page_entry);
	log_len = len + sizeof(struct nvmf_disc_rsp_page_hdr);
	log_buf = malloc(log_len);
	if (!log_buf) {
		ctrl_err(ep, "error allocating discovery log");
		return -ENOMEM;
	}
	memset(log_buf, 0, log_len);
	log_hdr = (struct nvmf_disc_rsp_page_hdr *)log_buf;
	log_ptr = log_hdr->entries;

	/*
	 * If the genctr changed the number of records
	 * might be different, so recheck to avoid empty
	 * or missing records.
	 */
	if (genctr != nofuse_genctr()) {
		free(log_buf);
		goto retry;
	}
	if (num_recs) {
		len = format_host_disc_log(ep->ctrl->hostnqn,
					   (uint8_t *)log_ptr, len);
		if (len < 0) {
			ctrl_err(ep, "error fetching discovery log entries");
			num_recs = 0;
		}
	}

	log_hdr->recfmt = 1;
	log_hdr->numrec = htole64(num_recs);
	log_hdr->genctr = htole64(genctr);
	if (log_len < data_offset) {
		ctrl_err(ep, "offset %lu beyond log page size %d",
			 data_offset, log_len);
		log_len = 0;
	} else {
		log_len -= data_offset;
		if (log_len > data_len)
			log_len = data_len;
		memcpy(data, log_buf + data_offset, log_len);
	}
	ctrl_info(ep, "discovery log page entries %d offset %lu len %d",
		  num_recs, data_offset, log_len);
	free(log_buf);
	ep->ctrl->aen_masked &= ~NVME_AEN_CFG_DISC_CHANGE;
	return log_len;
}

static int format_ana_log(struct nofuse_queue *ep,
			  void *data, off_t data_offset, size_t data_len)
{
	int len, log_len;
	uint8_t *log_buf, *grp_ptr;
	struct nvme_ana_rsp_hdr *log_hdr;
	struct nvme_ana_group_desc *desc;
	int grp;

	log_len = sizeof(*log_hdr) +
		MAX_ANAGRPID * sizeof(struct nvme_ana_group_desc) +
		MAX_NSID * sizeof(uint32_t);
	log_buf = malloc(log_len);
	if (!log_buf) {
		ctrl_err(ep, "error allocating ana log");
		return -ENOMEM;
	}
	memset(log_buf, 0, log_len);
	log_hdr = (struct nvme_ana_rsp_hdr *)log_buf;

	len = ana_log_entries(ep->ctrl->subsys->id,
			     ep->port->portid,
			     log_buf, log_len);
	if (len < 0) {
		ctrl_err(ep, "error fetching ana log entries");
		log_hdr->ngrps = 0;
	}

	grp_ptr = (uint8_t *)log_hdr->entries;
	for (grp = 0; grp < le32toh(log_hdr->ngrps); grp++) {
		desc = (struct nvme_ana_group_desc *)grp_ptr;
		ctrl_info(ep, "ANA grp %d (state %d, chgcnt %lu)",
			  desc->grpid, desc->state, le64toh(desc->chgcnt));
		grp_ptr += sizeof(*desc);
		grp_ptr += le32toh(desc->nnsids) * sizeof(uint32_t);
	}
	if (log_len < data_offset) {
		ctrl_err(ep, "offset %lu beyond log page size %d",
			 data_offset, log_len);
		log_len = 0;
	} else {
		log_len -= data_offset;
		if (log_len > data_len)
			log_len = data_len;
		memcpy(data, log_buf + data_offset, log_len);
	}
	ctrl_info(ep, "ana log page entries %d offset %lu len %d",
		  le32toh(log_hdr->ngrps), data_offset, log_len);
	free(log_buf);
	ep->ctrl->aen_masked &= ~NVME_AEN_CFG_ANA_CHANGE;
	return log_len;
}

static int format_ns_chg_log(struct nofuse_queue *ep, void *data,
			     off_t data_offset, size_t data_len)
{
	int log_len, ns_changed_log_len = sizeof(uint32_t) * 1024;

	log_len = ns_changed_log_len;
	pthread_mutex_lock(&ep->ctrl->ctrl_mutex);
	if (log_len < data_offset) {
		ctrl_err(ep, "offset %lu beyond log pag size %d",
			 data_offset, log_len);
		log_len = 0;
	} else {
		log_len -= data_offset;
		if (log_len > data_len)
			log_len = data_len;
		/* data_offset is in bytes, ns_changed_log[] holds NSIDs */
		memcpy(data, (uint8_t *)ep->ctrl->ns_changed_log + data_offset,
		       log_len);
	}
	ctrl_info(ep, "ns changed entries %ld offset %lu len %d",
		  log_len / sizeof(uint32_t), data_offset, log_len);
	memset(ep->ctrl->ns_changed_log, 0, ns_changed_log_len);
	ep->ctrl->aen_masked &= ~NVME_AEN_CFG_NS_ATTR;
	pthread_mutex_unlock(&ep->ctrl->ctrl_mutex);
	return log_len;
}

/*
 * Commands Supported and Effects log page: the commands handle_request()
 * handles, like a kernel target lists its own.  Return the length of
 * the part from 'offset' copied to 'data'.
 */
static int format_effects_log(uint8_t *data, uint64_t offset, int len)
{
	struct nvme_effects_log log;

	if (offset >= sizeof(log))
		return 0;
	memset(&log, 0, sizeof(log));
	log.acs[nvme_admin_get_log_page] =
	log.acs[nvme_admin_identify] =
	log.acs[nvme_admin_set_features] =
	log.acs[nvme_admin_get_features] =
	log.acs[nvme_admin_async_event] =
	log.acs[nvme_admin_keep_alive] =
		htole32(NVME_CMD_EFFECTS_CSUPP);
	/*
	 * Changes the LBA size, and the data with SES 1; to be submitted
	 * with no other commands outstanding (CSE 2), see handle_format()
	 */
	log.acs[nvme_admin_get_lba_status] = htole32(NVME_CMD_EFFECTS_CSUPP);
	log.acs[nvme_admin_format_nvm] =
		htole32(NVME_CMD_EFFECTS_CSUPP | NVME_CMD_EFFECTS_LBCC |
			NVME_CMD_EFFECTS_NCC | (2 << 16));
	log.iocs[nvme_cmd_read] =
	log.iocs[nvme_cmd_flush] =
	log.iocs[nvme_cmd_dsm] =
	log.iocs[nvme_cmd_resv_register] =
	log.iocs[nvme_cmd_resv_report] =
	log.iocs[nvme_cmd_resv_acquire] =
	log.iocs[nvme_cmd_resv_release] =
		htole32(NVME_CMD_EFFECTS_CSUPP);
	log.iocs[nvme_cmd_write] =
	log.iocs[nvme_cmd_write_zeroes] =
		htole32(NVME_CMD_EFFECTS_CSUPP | NVME_CMD_EFFECTS_LBCC);
	len = MIN((uint64_t)len, sizeof(log) - offset);
	memcpy(data, (uint8_t *)&log + offset, len);
	return len;
}

/*
 * Firmware Slot Information log page: the single read-only slot 1 is
 * active and holds the firmware revision of Identify Controller.
 */
static int format_fw_slot_log(uint8_t *data, uint64_t offset, int len)
{
	struct nvme_fw_slot_info_log log;

	if (offset >= sizeof(log))
		return 0;
	memset(&log, 0, sizeof(log));
	log.afi = 1;
	memcpy(&log.frs[0], firmware_rev,
	       MIN(strlen(firmware_rev), sizeof(log.frs[0])));
	len = MIN((uint64_t)len, sizeof(log) - offset);
	memcpy(data, (uint8_t *)&log + offset, len);
	return len;
}

/*
 * Feature Identifiers Supported and Effects log page: the features
 * handle_get_features() and handle_set_features() handle, and their
 * scope; not the mandatory ones which just read as zeroes.
 */
static int format_features_log(struct nofuse_queue *ep, uint8_t *data,
			       uint64_t offset, int len)
{
	struct nvme_supported_features_log log;

	if (offset >= sizeof(log))
		return 0;
	memset(&log, 0, sizeof(log));
	log.fis[NVME_FEAT_NUM_QUEUES] =
	log.fis[NVME_FEAT_ASYNC_EVENT] =
	log.fis[NVME_FEAT_KATO] =
		htole32(NVME_FIS_FSUPP | NVME_FIS_CSCPE);
	if (ep->ctrl->subsys->wce)
		log.fis[NVME_FEAT_VOLATILE_WC] =
			htole32(NVME_FIS_FSUPP | NVME_FIS_CSCPE);
	log.fis[NVME_FEAT_LBA_STS_ATTR] =
		htole32(NVME_FIS_FSUPP | NVME_FIS_CSCPE);
	log.fis[NVME_FEAT_RESV_MASK] =
	log.fis[NVME_FEAT_RESV_PERSIST] =
		htole32(NVME_FIS_FSUPP | NVME_FIS_NSCPE);
	len = MIN((uint64_t)len, sizeof(log) - offset);
	memcpy(data, (uint8_t *)&log + offset, len);
	return len;
}

static int handle_get_log_page(struct nofuse_queue *ep, struct ep_qe *qe,
			       struct nvme_command *cmd, uint64_t addr,
			       uint32_t len, uint32_t key)
{
	uint32_t *log_page;
	int ret = 0, log_len;
	uint64_t offset = le64toh(cmd->get_log_page.lpo);

	ctrl_info(ep, "nvme_get_log_page opcode %02x lid %02x offset %lu len %lu",
		  cmd->get_log_page.opcode, cmd->get_log_page.lid,
		  (unsigned long)offset, (unsigned long)qe->data_len);

	qe->data_pos = offset;
	switch (cmd->get_log_page.lid) {
	case NVME_LOG_SUPPORTED:
		log_page = qe->data;
		memset(log_page, 0, qe->data_len);
		log_page[NVME_LOG_SUPPORTED] = htole32(1);
		log_page[NVME_LOG_ERROR] = htole32(1);
		log_page[NVME_LOG_CMD_EFFECTS] = htole32(1);
		if (ep->ctrl->subsys->type == NVME_NQN_NVM) {
			log_page[NVME_LOG_SMART] = htole32(1);
			log_page[NVME_LOG_FW_SLOT] = htole32(1);
			log_page[NVME_LOG_FEATURES] = htole32(1);
			log_page[NVME_LOG_CHANGED_NS] = htole32(1);
			log_page[NVME_LOG_ANA] = htole32(1);
			log_page[NVME_LOG_LBA_STATUS] = htole32(1);
			log_page[NVME_LOG_RESERVATION] = htole32(1);
		} else
			log_page[NVME_LOG_DISC] = htole32(1);

		log_len = qe->data_len;
		break;
	case NVME_LOG_RESERVATION: {
		struct nvme_pr_log resv_log;

		/* Reservation Notification log, one entry per read */
		if (ep->ctrl->subsys->type != NVME_NQN_NVM)
			return NVME_SC_INVALID_LOG_PAGE | NVME_SC_DNR;
		log_len = read_resv_log(ep->ctrl, &resv_log);
		log_len = MIN((uint64_t)log_len, qe->data_len);
		memcpy(qe->data, &resv_log, log_len);
		break;
	}
	case NVME_LOG_ERROR:
		/*
		 * Error Information Log: command errors aren't recorded, so
		 * all entries have an Error Count of 0, i.e. are invalid.
		 */
		log_len = qe->data_len;
		memset(qe->data, 0, log_len);
		break;
	case NVME_LOG_SMART:
		/* SMART Log */
		log_len = qe->data_len;
		memset(qe->data, 0, log_len);
		break;
	case NVME_LOG_LBA_STATUS: {
		/*
		 * LBA Status Information: no potentially unrecoverable
		 * LBAs are tracked, so no namespace elements, and nothing
		 * for the host to look for (see handle_get_lba_status())
		 */
		struct nvme_lba_status_log lsl = {
			.lslplen = htole32(sizeof(lsl)),
		};

		if (ep->ctrl->subsys->type != NVME_NQN_NVM)
			return NVME_SC_INVALID_LOG_PAGE | NVME_SC_DNR;
		if (qe->data_pos >= sizeof(lsl)) {
			log_len = 0;
			break;
		}
		log_len = MIN(sizeof(lsl) - qe->data_pos, qe->data_len);
		memcpy(qe->data, (uint8_t *)&lsl + qe->data_pos, log_len);
		break;
	}
	case NVME_LOG_FW_SLOT:
		if (ep->ctrl->subsys->type != NVME_NQN_NVM)
			return NVME_SC_INVALID_LOG_PAGE | NVME_SC_DNR;
		log_len = format_fw_slot_log(qe->data, qe->data_pos,
					     qe->data_len);
		break;
	case NVME_LOG_FEATURES:
		if (ep->ctrl->subsys->type != NVME_NQN_NVM)
			return NVME_SC_INVALID_LOG_PAGE | NVME_SC_DNR;
		log_len = format_features_log(ep, qe->data, qe->data_pos,
					      qe->data_len);
		break;
	case NVME_LOG_CMD_EFFECTS:
		/* Commands Supported and Effects Log, of the NVM command set */
		if (cmd->get_log_page.csi != NVME_CSI_NVM)
			return NVME_SC_INVALID_LOG_PAGE;
		log_len = format_effects_log(qe->data, qe->data_pos,
					     qe->data_len);
		break;
	case NVME_LOG_CHANGED_NS:
		/* Changed Namespace Log */
		log_len = format_ns_chg_log(ep, qe->data, qe->data_pos,
					    qe->data_len);
		if (log_len < 0) {
			ctrl_err(ep, "%s: changed namespace log failed",
				 __func__);
			return NVME_SC_INTERNAL;
		}
		break;
	case NVME_LOG_ANA:
		/* ANA Log */
		log_len = format_ana_log(ep, qe->data, qe->data_pos,
					 qe->data_len);
		if (log_len < 0) {
			ctrl_err(ep, "%s: ana log failed",
				 __func__);
			return NVME_SC_INTERNAL;
		}
		break;
	case NVME_LOG_DISC:
		/* Discovery log */
		log_len = format_disc_log(ep, qe->data, qe->data_pos,
					  qe->data_len);
		if (log_len < 0) {
			ctrl_err(ep, "%s: discovery log failed",
				__func__);
			return NVME_SC_INTERNAL;
		}
		break;
	default:
		/* the status for a log page not supported, or reserved */
		ctrl_err(ep, "%s: lid %02x not supported",
			 __func__, cmd->get_log_page.lid);
		return NVME_SC_INVALID_LOG_PAGE | NVME_SC_DNR;
	}
	if (log_len > qe->data_len) {
		ctrl_err(ep, "truncating log page");
		log_len = qe->data_len;
	}
	/*
	 * Return all the bytes the host asked for, zeroes beyond the end of
	 * the log page.  Otherwise its buffer keeps whatever it had there,
	 * like Linux nvmet before 29b8758b4700 ("nvmet: don't return memory
	 * contents beyond valid data when reading ANA log page").  qe->data
	 * holds data_len bytes, see the MDTS check in handle_request().
	 */
	if (log_len < qe->data_len) {
		memset((uint8_t *)qe->data + log_len, 0,
		       qe->data_len - log_len);
		log_len = qe->data_len;
	}
	ret = ep->ops->rma_write(ep, qe, qe->data, qe->data_addr, log_len,
				 qe->data_key, qe->data_mr);
	if (ret)
		ctrl_err(ep, "rma_write failed with error %d", ret);

	return ret;
}

/*
 * Check that the 'nlb' (0's based) blocks starting at 'slba' are within
 * the namespace.  Without this a read beyond the end returns zeroes, as
 * the backends treat objects beyond the end of the VDI as unwritten.
 */
static bool lba_range_valid(struct nofuse_namespace *ns, uint64_t slba,
			    uint32_t nlb)
{
	uint64_t nsze = (uint64_t)ns->size / ns->blksize;

	return slba < nsze && nlb < nsze - slba;
}

static int handle_read(struct nofuse_queue *ep, struct ep_qe *qe,
		       struct nvme_command *cmd)
{
	uint32_t nsid = le32toh(cmd->rw.nsid);
	int status;

	qe_get_ns(ep, qe, nsid);
	if (!qe->ns) {
		ctrl_err(ep, "invalid nsid %u", nsid);
		return NVME_SC_INVALID_NS;
	}
	if (!qe->ns->registered) {
		qe_put_ns(qe);
		return NVME_SC_NS_NOT_READY;
	}

	if (nofuse_node_in_recovery()) {
		qe_put_ns(qe);
		return NVME_SC_ANA_TRANSITION;
	}

	status = ns_resv_admit(ep, qe, false);
	if (status) {
		qe_put_ns(qe);
		return status;
	}

	if (!lba_range_valid(qe->ns, le64toh(cmd->rw.slba),
			     le16toh(cmd->rw.length))) {
		ctrl_err(ep, "nsid %u read slba %"PRIu64" nlb %u out of range",
			 nsid, le64toh(cmd->rw.slba),
			 le16toh(cmd->rw.length) + 1);
		qe_put_ns(qe);
		return NVME_SC_LBA_RANGE | NVME_SC_DNR;
	}

	qe->opcode = nvme_cmd_read;
	qe->data_pos = le64toh(cmd->rw.slba) * qe->ns->blksize;
	/* NLB is 0's based: 0 means 1 block. */
	qe->data_remaining = (le32toh(cmd->rw.length) + 1) * qe->ns->blksize;
	qe->iovec.iov_base = qe->data;
	qe->iovec.iov_len = qe->data_len;

	ctrl_info(ep, "nsid %u tag %#x ccid %#x read pos %"PRIu64" len %"PRIu64,
		  nsid, qe->tag, qe->ccid, qe->data_pos, qe->data_len);

	/* Kick off namespace op */
	return handle_data(ep, qe, -EINPROGRESS);
}

/*
 * Fail a command whose data the host sent in the capsule with 'status'.
 * Over TCP that data follows the command in the stream, so it has to be
 * read even if the command fails; otherwise the next PDU would be parsed
 * from the middle of it.
 */
static int fail_inline_data(struct nofuse_queue *ep, struct ep_qe *qe,
			    int status)
{
	int ret;

	ret = ep->ops->rma_read(ep, qe, qe->data, qe->data_addr,
				qe->data_len, qe->data_key, qe->data_mr);
	if (ret < 0) {
		ctrl_err(ep, "tag %#x rma_read error %d", qe->tag, ret);
		return ret;
	}
	return status;
}

static int handle_write(struct nofuse_queue *ep, struct ep_qe *qe,
			struct nvme_command *cmd)
{
	uint8_t sgl_type = cmd->rw.dptr.sgl.type;
	bool inline_data = (sgl_type & 0x0f) == NVME_SGL_FMT_OFFSET;
	uint32_t nsid = le32toh(cmd->rw.nsid);
	uint32_t cdw12 = le64toh(cmd->common.cdw12);
	int ret, status;

	qe_get_ns(ep, qe, nsid);
	if (!qe->ns) {
		ctrl_err(ep, "invalid namespace %d", nsid);
		status = NVME_SC_INVALID_NS;
		goto out_fail;
	}
	if (!qe->ns->registered) {
		status = NVME_SC_NS_NOT_READY;
		goto out_fail;
	}

	if (nofuse_node_in_recovery()) {
		status = NVME_SC_ANA_TRANSITION;
		goto out_fail;
	}

	status = ns_resv_admit(ep, qe, true);
	if (status)
		goto out_fail;

	if (!lba_range_valid(qe->ns, le64toh(cmd->rw.slba),
			     le16toh(cmd->rw.length))) {
		ctrl_err(ep, "nsid %u write slba %"PRIu64" nlb %u out of range",
			 nsid, le64toh(cmd->rw.slba),
			 le16toh(cmd->rw.length) + 1);
		status = NVME_SC_LBA_RANGE | NVME_SC_DNR;
		goto out_fail;
	}

	qe->opcode = nvme_cmd_write;
	qe->data_pos = le64toh(cmd->rw.slba) * qe->ns->blksize;
	/* NLB is 0's based: 0 means 1 block. */
	qe->data_remaining = (le32toh(cmd->rw.length) + 1) * qe->ns->blksize;
	qe->fua = (cdw12 & ((uint32_t)1 << 30));
	qe->iovec.iov_base = qe->data;
	qe->iovec.iov_len = qe->data_len;

	if (inline_data) {
		ctrl_info(ep, "nsid %u tag %#x ccid %#x inline write "
			  "pos %"PRIu64" len %"PRIu64"/%"PRIu64,
			  nsid, qe->tag, qe->ccid,
			  qe->data_pos, qe->data_len, qe->data_remaining);
		ret = ep->ops->rma_read(ep, qe, qe->data, qe->data_addr,
					qe->data_len, qe->data_key, qe->data_mr);
		if (ret < 0) {
			ctrl_err(ep, "tag %#x rma_read error %d",
				 qe->tag, ret);
			return ret;
		}
		return handle_data(ep, qe, -EINPROGRESS);
	}

	ret = qe->ns->ops->ns_prep_read(ep, qe);
	if (ret && ret != -EINPROGRESS) {
		ctrl_err(ep, "prep_rma_read failed with error %d", ret);
	} else
		ctrl_info(ep, "nsid %u tag %#x ccid %#x write pos %"PRIu64
			  " len %"PRIu64"/%"PRIu64,
			  nsid, qe->tag, qe->ccid, qe->data_pos,
			  qe->data_len, qe->data_remaining);

	return ret;

out_fail:
	qe_put_ns(qe);
	return inline_data ? fail_inline_data(ep, qe, status) : status;
}

/*
 * Write Zeroes: deallocate the blocks, as deallocated blocks read as zero
 * (DLFEAT, see handle_identify_ns()), whether or not the host asked for
 * that with DEAC. The command has no data, so put a single DSM range
 * descriptor into the buffer of the command and run it as a deallocate
 * of the namespace backend.
 */
static int handle_write_zeroes(struct nofuse_queue *ep, struct ep_qe *qe,
			       struct nvme_command *cmd)
{
	uint32_t nsid = le32toh(cmd->write_zeroes.nsid);
	uint64_t slba = le64toh(cmd->write_zeroes.slba);
	uint16_t nlb = le16toh(cmd->write_zeroes.length);
	struct nvme_dsm_range *range;
	int status;

	qe_get_ns(ep, qe, nsid);
	if (!qe->ns) {
		ctrl_err(ep, "write zeroes: invalid namespace %d", nsid);
		return NVME_SC_INVALID_NS | NVME_SC_DNR;
	}
	if (!qe->ns->registered) {
		status = NVME_SC_NS_NOT_READY;
		goto out_fail;
	}

	if (nofuse_node_in_recovery()) {
		status = NVME_SC_ANA_TRANSITION;
		goto out_fail;
	}

	status = ns_resv_admit(ep, qe, true);
	if (status)
		goto out_fail;

	if (!lba_range_valid(qe->ns, slba, nlb)) {
		ctrl_err(ep, "nsid %u write zeroes slba %"PRIu64" nlb %u "
			 "out of range", nsid, slba, nlb + 1);
		status = NVME_SC_LBA_RANGE | NVME_SC_DNR;
		goto out_fail;
	}

	/*
	 * No data: TCP has no buffer for the command then, RDMA one of
	 * NVMF_MDTS_SIZE; the transport frees ours on releasing the tag.
	 */
	if (!qe->data) {
		qe->data = malloc(sizeof(*range));
		if (!qe->data) {
			status = NVME_SC_INTERNAL;
			goto out_fail;
		}
	}
	range = qe->data;
	memset(range, 0, sizeof(*range));
	range->slba = htole64(slba);
	/* NLB is 0's based here, but not in a range descriptor */
	range->nlb = htole32((uint32_t)nlb + 1);
	qe->data_len = sizeof(*range);
	qe->opcode = nvme_cmd_dsm;
	qe->data_remaining = 0;
	qe->iovec.iov_base = qe->data;
	qe->iovec.iov_len = qe->data_len;

	ctrl_info(ep, "nsid %u tag %#x ccid %#x write zeroes slba %"PRIu64
		  " nlb %u", nsid, qe->tag, qe->ccid, slba, nlb + 1);
	return handle_data(ep, qe, -EINPROGRESS);

out_fail:
	qe_put_ns(qe);
	return status;
}

/*
 * Dataset Management (discard/TRIM): receives the host's range
 * descriptors and hands them to the namespace backend, which removes
 * whichever whole sheepdog data objects they fully cover and zeroes the
 * partial ones. See the comment on ns_discard_ranges() for why removing
 * is equivalent to zeroing.
 */
static int handle_dsm(struct nofuse_queue *ep, struct ep_qe *qe,
		      struct nvme_command *cmd)
{
	uint8_t sgl_type = cmd->dsm.dptr.sgl.type;
	bool inline_data = sgl_type == NVME_SGL_FMT_OFFSET;
	uint32_t nsid = le32toh(cmd->dsm.nsid);
	int ret, status;

	qe_get_ns(ep, qe, nsid);
	if (!qe->ns) {
		ctrl_err(ep, "dsm: invalid namespace %d", nsid);
		status = NVME_SC_INVALID_NS;
		goto out_fail;
	}
	if (!qe->ns->registered) {
		status = NVME_SC_NS_NOT_READY;
		goto out_fail;
	}

	if (nofuse_node_in_recovery()) {
		status = NVME_SC_ANA_TRANSITION;
		goto out_fail;
	}

	status = ns_resv_admit(ep, qe, true);
	if (status)
		goto out_fail;

	qe->opcode = nvme_cmd_dsm;
	qe->data_remaining = qe->data_len;
	qe->iovec.iov_base = qe->data;
	qe->iovec.iov_len = qe->data_len;

	if (inline_data) {
		ret = ep->ops->rma_read(ep, qe, qe->data, qe->data_addr,
					qe->data_len, qe->data_key,
					qe->data_mr);
		if (ret < 0) {
			ctrl_err(ep, "dsm: tag %#x rma_read error %d",
				 qe->tag, ret);
			return ret;
		}
		return handle_data(ep, qe, -EINPROGRESS);
	}

	ret = qe->ns->ops->ns_prep_read(ep, qe);
	if (ret)
		ctrl_err(ep, "dsm: prep_rma_read failed with error %d", ret);
	else
		ctrl_info(ep, "nsid %u tag %#x ccid %#x dsm len %"PRIu64,
			  nsid, qe->tag, qe->ccid, qe->data_len);

	return ret;

out_fail:
	qe_put_ns(qe);
	return inline_data ? fail_inline_data(ep, qe, status) : status;
}

/*
 * subsys->wce (-> id.vwc advertised in handle_identify_ctrl()) tells
 * the host this controller has a volatile write cache -- true when
 * sheep runs with nosync, ie writes land in the page cache of every
 * replica without O_SYNC. Writes still only complete once every replica
 * has acknowledged them, so the cache is coherent: flush only has to force
 * the page cache out to disk, which cluster_store_sync() does for the
 * object stores of all nodes, failing the flush with a write fault should
 * a node fail to. Without a volatile write cache there is nothing to flush.
 *
 * cluster_store_sync() can block for a long time under sustained write
 * load, so it runs as the ->fn() of a work item on sys->nvmet_flush_wqueue
 * (a dedicated worker thread, see its doc comment in sheep_priv.h), not on
 * the queue thread. Without anything to sync the response still takes
 * the same way, through ->done(), to keep a single path. ->done() runs
 * on the main thread (see lib/work.c), not on this qe's ep->pthread, and
 * uring.c's doc comment documents the invariant that ep/qes_map state
 * must only be touched from ep->pthread. So ->done() can't send the
 * response itself; it hands qe back to ep->pthread via queue_defer_qe(),
 * and handle_flush_complete() -- called from queue.c's
 * queue_drain_io_done() on ep->pthread -- actually sends it.
 */
struct flush_work {
	struct work work;
	struct ep_qe *qe;
};

static void flush_work_fn(struct work *work)
{
	struct flush_work *fw = container_of(work, struct flush_work, work);
	int ret;

	ret = cluster_store_sync();
	if (ret == SD_RES_EIO)
		fw->qe->async_status = NVME_SC_WRITE_FAULT;
	else if (ret != SD_RES_SUCCESS)
		fw->qe->async_status = sd_res_to_nvme_status(ret);
}

static void flush_work_done(struct work *work)
{
	struct flush_work *fw = container_of(work, struct flush_work, work);
	struct ep_qe *qe = fw->qe;

	queue_defer_qe(qe->ep, qe);
	free(fw);
}

static void flush_complete(void *data)
{
	struct flush_work *fw = xzalloc(sizeof(*fw));

	fw->qe = data;
	fw->qe->async_status = NVME_SC_SUCCESS;
	if (fw->qe->ep->ctrl->subsys->wce)
		fw->work.fn = flush_work_fn;
	fw->work.done = flush_work_done;
	queue_work(sys->nvmet_flush_wqueue, &fw->work);
}

int handle_flush_complete(struct nofuse_queue *ep, struct ep_qe *qe)
{
	int ret;

	if (qe->async_status != NVME_SC_SUCCESS)
		ctrl_err(ep, "flush: tag %#x failed, status %#x",
			 qe->tag, qe->async_status);
	set_response(&qe->resp, qe->ccid, qe->async_status);
	ret = ep->ops->send_rsp(ep, qe, &qe->resp);
	if (ret < 0)
		ctrl_err(ep, "flush: tag %#x send_rsp failed with error %d",
			 qe->tag, ret);
	return ret;
}

static int handle_flush(struct nofuse_queue *ep, struct ep_qe *qe,
			struct nvme_command *cmd)
{
	uint32_t nsid = le32toh(cmd->common.nsid);
	int status;

	qe_get_ns(ep, qe, nsid);
	if (!qe->ns) {
		ctrl_err(ep, "flush: invalid namespace %d", nsid);
		return NVME_SC_INVALID_NS;
	}
	if (!qe->ns->registered) {
		qe_put_ns(qe);
		return NVME_SC_NS_NOT_READY;
	}

	/* like on a kernel target, flush belongs to the write commands */
	status = ns_resv_admit(ep, qe, true);
	if (status) {
		qe_put_ns(qe);
		return status;
	}

	ctrl_info(ep, "nsid %u tag %#x ccid %#x flush",
		  nsid, qe->tag, qe->ccid);

	/* queue_drain_io_done() (queue.c) dispatches on this. */
	qe->opcode = nvme_cmd_flush;

	flush_complete(qe);

	return 0;
}

/*
 * Reservations (see sheep/resv.c).  Register, Acquire and Release change the
 * reservation on all nodes, which blocks on cluster requests, and for a
 * preempt on the nodes completing the commands of the preempted hosts.  So
 * once their data has arrived (handle_resv_data()) they run as the ->fn() of
 * a work item on sys->nvmet_resv_wqueue, and ->done() hands the qe back to
 * ep->pthread with queue_defer_qe() to send the response, like for flush.
 */
bool is_resv_cmd(int opcode)
{
	return opcode == nvme_cmd_resv_register ||
		opcode == nvme_cmd_resv_acquire ||
		opcode == nvme_cmd_resv_release;
}

struct resv_work {
	struct work work;
	struct ep_qe *qe;
	struct sd_req req;
	uint8_t hostid[16];
};

static void resv_work_fn(struct work *work)
{
	struct resv_work *rw = container_of(work, struct resv_work, work);
	int ret;

	ret = vdi_resv_change(&rw->req, rw->hostid);
	if (ret != SD_RES_SUCCESS)
		sd_debug("reservation %u/%u of VDI %"PRIx32": %s",
			 rw->req.resv.op, rw->req.resv.action,
			 rw->req.resv.vid, sd_strerror(ret));
	rw->qe->async_status = sd_res_to_resv_status(ret);
}

static void resv_work_done(struct work *work)
{
	struct resv_work *rw = container_of(work, struct resv_work, work);

	queue_defer_qe(rw->qe->ep, rw->qe);
	free(rw);
}

static int handle_resv_data(struct nofuse_queue *ep, struct ep_qe *qe)
{
	struct resv_work *rw = xzalloc(sizeof(*rw));
	uint32_t cdw10 = qe->resv_cdw10;
	uint64_t key;

	rw->qe = qe;
	rw->req.resv.vid = qe->ns->vid;
	rw->req.resv.action = cdw10 & 0x7;
	rw->req.resv.iekey = !!(cdw10 & NVME_PR_IGNORE_KEY);
	rw->req.resv.rtype = (cdw10 >> 8) & 0xff;
	memcpy(&key, qe->data, sizeof(key));
	rw->req.resv.crkey = le64toh(key);
	switch (qe->opcode) {
	case nvme_cmd_resv_register:
		rw->req.resv.op = SD_RESV_REGISTER;
		memcpy(&key, (uint8_t *)qe->data + 8, sizeof(key));
		rw->req.resv.nkey = le64toh(key);
		rw->req.resv.cptpl = cdw10 >> 30;
		break;
	case nvme_cmd_resv_acquire:
		rw->req.resv.op = SD_RESV_ACQUIRE;
		memcpy(&key, (uint8_t *)qe->data + 8, sizeof(key));
		rw->req.resv.nkey = le64toh(key);
		break;
	default:
		rw->req.resv.op = SD_RESV_RELEASE;
		break;
	}
	memcpy(rw->hostid, ep->ctrl->hostid, sizeof(rw->hostid));

	ctrl_info(ep, "nsid %u tag %#x ccid %#x reservation %u/%u rtype %u",
		  qe->ns->nsid, qe->tag, qe->ccid, rw->req.resv.op,
		  rw->req.resv.action, rw->req.resv.rtype);

	rw->work.fn = resv_work_fn;
	rw->work.done = resv_work_done;
	queue_work(sys->nvmet_resv_wqueue, &rw->work);
	return 0;
}

int handle_resv_complete(struct nofuse_queue *ep, struct ep_qe *qe)
{
	int ret;

	set_response(&qe->resp, qe->ccid, qe->async_status);
	ret = ep->ops->send_rsp(ep, qe, &qe->resp);
	if (ret < 0)
		ctrl_err(ep, "resv: tag %#x send_rsp failed with error %d",
			 qe->tag, ret);
	return ret;
}

/* Reservation Register, Acquire and Release */
static int handle_resv(struct nofuse_queue *ep, struct ep_qe *qe,
		       struct nvme_command *cmd)
{
	uint8_t sgl_type = cmd->common.dptr.sgl.type;
	bool inline_data = (sgl_type & 0x0f) == NVME_SGL_FMT_OFFSET;
	uint32_t nsid = le32toh(cmd->common.nsid);
	/* CRKEY, and NRKEY resp. PRKEY */
	size_t len = cmd->common.opcode == nvme_cmd_resv_release ? 8 : 16;
	int ret, status;

	qe_get_ns(ep, qe, nsid);
	if (!qe->ns) {
		ctrl_err(ep, "resv: invalid namespace %d", nsid);
		status = NVME_SC_INVALID_NS | NVME_SC_DNR;
		goto out_fail;
	}
	if (!qe->ns->registered) {
		status = NVME_SC_NS_NOT_READY;
		goto out_fail;
	}
	if (nofuse_node_in_recovery()) {
		status = NVME_SC_ANA_TRANSITION;
		goto out_fail;
	}
	if (qe->data_len < len) {
		status = NVME_SC_INVALID_FIELD | NVME_SC_DNR;
		goto out_fail;
	}

	qe->opcode = cmd->common.opcode;
	qe->resv_cdw10 = le32toh(cmd->common.cdw10);
	qe->data_remaining = qe->data_len;
	qe->iovec.iov_base = qe->data;
	qe->iovec.iov_len = qe->data_len;

	if (inline_data) {
		ret = ep->ops->rma_read(ep, qe, qe->data, qe->data_addr,
					qe->data_len, qe->data_key,
					qe->data_mr);
		if (ret < 0) {
			ctrl_err(ep, "resv: tag %#x rma_read error %d",
				 qe->tag, ret);
			return ret;
		}
		return handle_data(ep, qe, -EINPROGRESS);
	}

	ret = qe->ns->ops->ns_prep_read(ep, qe);
	if (ret)
		ctrl_err(ep, "resv: prep_rma_read failed with error %d", ret);
	return ret;

out_fail:
	qe_put_ns(qe);
	return inline_data ? fail_inline_data(ep, qe, status) : status;
}

/*
 * Format NVM: switch namespaces to another of the LBA formats (see
 * nvme_lbaf_shift[]), and with SES 1 deallocate all of their data, which
 * then reads as zero; without, the data stays as it is, just addressed
 * in other LBAs.  The LBA size is recorded in the inode header of the
 * namespace VDI, so it sticks across restarts, and follows the data onto
 * snapshots and clones; SD_OP_NOTIFY_NS_CHANGE has the targets on all
 * nodes pick it up.  Like reservation changes, this blocks on cluster
 * requests, so it runs as the ->fn() of a work item, and ->done() hands
 * the qe back to ep->pthread with queue_defer_qe() to send the response.
 */
struct format_work {
	struct work work;
	struct ep_qe *qe;
	uint8_t shift;
	bool erase;
	int nr_ns;
	struct nofuse_namespace *ns[];
};

static int format_ns(struct nofuse_queue *ep, struct nofuse_namespace *ns,
		     uint8_t shift, bool erase)
{
	uint32_t vid = uatomic_read(&ns->vid);
	struct sd_inode_header hdr;
	struct sd_req req;
	int ret, status;

	if (erase) {
		status = ns_erase(ep, ns);
		if (status != NVME_SC_SUCCESS) {
			ctrl_err(ep, "format: failed to erase nsid %u, "
				 "status %#x", ns->nsid, status);
			return status;
		}
	}

	ret = sd_write_object(vid_to_vdi_oid(vid), (char *)&shift,
			      sizeof(shift),
			      offsetof(struct sd_inode_header, nvme_lba_shift),
			      false);
	if (ret == SD_RES_READONLY)
		return ns_readonly_status(ns, vid_to_vdi_oid(vid));
	if (ret != SD_RES_SUCCESS) {
		ctrl_err(ep, "format: failed to write the inode of VDI %"PRIx32
			 ": %s", vid, sd_strerror(ret));
		return sd_res_to_nvme_status(ret);
	}

	/*
	 * Update the namespace here right away, rather than waiting for the
	 * event of the notification below: the host scans the namespaces
	 * as soon as it has the response.
	 */
	sd_mutex_lock(&ns->inode_lock);
	hdr = ns->inode->header;
	sd_mutex_unlock(&ns->inode_lock);
	hdr.nvme_lba_shift = shift;
	nvmet_update_ns_format(ns, &hdr);

	sd_init_req(&req, SD_OP_NOTIFY_NS_CHANGE);
	req.flags = SD_FLAG_CMD_WRITE;
	req.data_length = sizeof(vid);
	ret = exec_local_req(&req, &vid);
	if (ret != SD_RES_SUCCESS)
		ctrl_err(ep, "format: failed to notify the change of VDI "
			 "%"PRIx32": %s", vid, sd_strerror(ret));
	ctrl_info(ep, "format: nsid %u now has %u byte LBAs%s", ns->nsid,
		  1U << shift, erase ? ", erased" : "");
	return NVME_SC_SUCCESS;
}

static void format_work_fn(struct work *work)
{
	struct format_work *fw = container_of(work, struct format_work, work);
	struct ep_qe *qe = fw->qe;

	for (int i = 0; i < fw->nr_ns; i++) {
		qe->async_status = format_ns(qe->ep, fw->ns[i], fw->shift,
					     fw->erase);
		if (qe->async_status != NVME_SC_SUCCESS)
			break;
	}
}

static void format_work_done(struct work *work)
{
	struct format_work *fw = container_of(work, struct format_work, work);

	for (int i = 0; i < fw->nr_ns; i++)
		put_namespace(fw->ns[i]);
	queue_defer_qe(fw->qe->ep, fw->qe);
	free(fw);
}

int handle_format_complete(struct nofuse_queue *ep, struct ep_qe *qe)
{
	int ret;

	set_response(&qe->resp, qe->ccid, qe->async_status);
	ret = ep->ops->send_rsp(ep, qe, &qe->resp);
	if (ret < 0)
		ctrl_err(ep, "format: tag %#x send_rsp failed with error %d",
			 qe->tag, ret);
	return ret;
}

/* Whether namespace 'ns' can be formatted by 'ep', an NVMe status */
static int format_ns_check(struct nofuse_queue *ep,
			   struct nofuse_namespace *ns)
{
	uint32_t seq;
	int ret;

	if (!ns->registered)
		return NVME_SC_NS_NOT_READY;
	if (ns->readonly)
		return NVME_SC_NS_WRITE_PROTECTED | NVME_SC_DNR;
	/* a format changes the data, like a write */
	ret = vdi_resv_check(ns->vid, ep->ctrl->hostid, true, &seq);
	if (ret == SD_RES_AGAIN) {
		ns_resv_load(ns);
		return NVME_SC_NS_NOT_READY;
	}
	if (ret != SD_RES_SUCCESS)
		return NVME_SC_RESERVATION_CONFLICT | NVME_SC_DNR;
	return NVME_SC_SUCCESS;
}

static int handle_format(struct nofuse_queue *ep, struct ep_qe *qe,
			 struct nvme_command *cmd)
{
	uint32_t nsid = le32toh(cmd->format.nsid);
	uint32_t cdw10 = le32toh(cmd->format.cdw10);
	unsigned int lbaf = (cdw10 & 0xf) | ((cdw10 >> 12) & 0x3) << 4;
	unsigned int pi = (cdw10 >> 5) & 0x7;
	unsigned int ses = (cdw10 >> 9) & 0x7;
	struct nofuse_namespace *ns;
	struct format_work *fw;
	int status = NVME_SC_SUCCESS;

	ctrl_info(ep, "nsid %#x tag %#x ccid %#x format lbaf %u ses %u",
		  nsid, qe->tag, qe->ccid, lbaf, ses);

	/* No metadata, so no protection information either */
	if (lbaf >= NVME_NR_LBAF || pi)
		return NVME_SC_INVALID_FORMAT | NVME_SC_DNR;
	/* No Cryptographic Erase, see FNA */
	if (ses > 1)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	if (nofuse_node_in_recovery())
		return NVME_SC_ANA_TRANSITION;

	if (nsid == NVME_NSID_ALL) {
		fw = xzalloc(sizeof(*fw));
		for (nsid = 1; nsid <= MAX_NSID; nsid++) {
			ns = lookup_namespace(ep->ctrl, nsid);
			if (!ns)
				continue;
			fw = xrealloc(fw, sizeof(*fw) +
				      (fw->nr_ns + 1) * sizeof(ns));
			fw->ns[fw->nr_ns++] = ns;
			status = format_ns_check(ep, ns);
			if (status != NVME_SC_SUCCESS)
				break;
		}
	} else {
		ns = lookup_namespace(ep->ctrl, nsid);
		if (!ns)
			return NVME_SC_INVALID_NS | NVME_SC_DNR;
		fw = xzalloc(sizeof(*fw) + sizeof(ns));
		fw->ns[fw->nr_ns++] = ns;
		status = format_ns_check(ep, ns);
	}
	if (status != NVME_SC_SUCCESS) {
		for (int i = 0; i < fw->nr_ns; i++)
			put_namespace(fw->ns[i]);
		free(fw);
		return status;
	}

	fw->qe = qe;
	fw->shift = nvme_lbaf_shift[lbaf];
	fw->erase = ses == 1;
	qe->opcode = nvme_admin_format_nvm;
	qe->async_status = NVME_SC_SUCCESS;
	fw->work.fn = format_work_fn;
	fw->work.done = format_work_done;
	queue_work(sys->nvmet_resv_wqueue, &fw->work);
	return -EINPROGRESS;
}

/*
 * Get LBA Status (NVM Command Set specification, section 4.2.1), mapping
 * the LBA range to the data objects of the VDI:
 *
 * - Action Type 02h (allocated LBAs): a data object is allocated if its
 *   entry in data_vdi_id[] is set, so report the runs of allocated
 *   objects, at the granularity of an object (see TLBAAG).
 * - Action Type 10h (scan for potentially unrecoverable LBAs): check
 *   which allocated data objects of the range still have enough replicas
 *   to be recovered, see lbas_scan_chunk(). The blocks of a lost one read
 *   as zero (see vdi_submit_read()), so report them as ones which may
 *   read successfully.
 * - Action Type 11h (tracked potentially unrecoverable LBAs): nothing is
 *   tracked, so there is nothing to report.
 *
 * The entries of data_vdi_id[] are read from the VDI object, not taken
 * from the cached inode: that may miss objects which another node
 * created. Both can take long for a large range, and a scan asks the
 * nodes about every object, so this runs as a work item on sys->nvmet_lbas_wqueue, like a
 * format.
 */
#define LBAS_IDX_CHUNK	1024

struct lbas_work {
	struct work work;
	struct ep_qe *qe;
	struct nofuse_namespace *ns;
	/* the epoch a scan started in, see lbas_scan_valid() */
	uint32_t epoch;
	uint8_t atype;
	uint64_t slba;
	uint64_t elba;
	uint32_t len;
};

struct lbas_list {
	struct nvme_lba_status *hdr;
	uint32_t max_descs;
	uint32_t nr_descs;
	bool full;
};

/*
 * Add blocks [slba, elba) with LBA Range Status 'lbars' to 'list', merging
 * them into the last descriptor if contiguous and of the same status.
 * Returns false if the list is full.
 */
static bool lbas_add(struct lbas_list *list, uint64_t slba, uint64_t elba,
		     uint8_t lbars)
{
	struct nvme_lba_status_desc *desc;

	while (slba < elba) {
		/* NLB is 0's based and 32 bit */
		uint64_t nlb = min(elba - slba, (uint64_t)UINT32_MAX + 1);

		desc = list->nr_descs ? &list->hdr->descs[list->nr_descs - 1] :
			NULL;
		if (desc && desc->status == lbars &&
		    le64toh(desc->dslba) + le32toh(desc->nlb) + 1 == slba &&
		    (uint64_t)le32toh(desc->nlb) + 1 + nlb <=
		    (uint64_t)UINT32_MAX + 1) {
			desc->nlb = htole32(le32toh(desc->nlb) + nlb);
		} else {
			if (list->nr_descs == list->max_descs) {
				list->full = true;
				return false;
			}
			desc = &list->hdr->descs[list->nr_descs++];
			memset(desc, 0, sizeof(*desc));
			desc->dslba = htole64(slba);
			desc->nlb = htole32(nlb - 1);
			desc->status = lbars;
		}
		slba += nlb;
	}
	return true;
}

/* The data objects of a scan which a node is asked about */
struct lbas_node {
	const struct sd_node *node;
	uint64_t *oids;
	uint32_t nr;
};

/*
 * For a scan: find which of the data objects of 'vids', the data_vdi_id[]
 * entries of the objects 'idx' to 'idx' + 'nr' - 1, are lost, without
 * reading them: ask every node with replicas of them which ones it
 * doesn't have (SD_OP_OIDS_EXIST, as 'dog vdi check' does), and set
 * lost[i] for the objects with fewer replicas left than needed to recover
 * them: one, or the number of data strips with erasure coding. Returns
 * an SD_RES_* code.
 */
static int lbas_scan_chunk(const uint32_t *vids, uint32_t idx, uint32_t nr,
			   bool *lost)
{
	struct vnode_info *vinfo = get_vnode_info();
	struct lbas_node *nodes = xcalloc(vinfo->nr_nodes, sizeof(*nodes));
	uint8_t *present = xcalloc(nr, sizeof(*present));
	uint8_t *needed = xcalloc(nr, sizeof(*needed));
	int nr_nodes = 0, ret = SD_RES_SUCCESS;

	for (uint32_t i = 0; i < nr; i++) {
		const struct sd_vnode *vnodes[SD_MAX_COPIES];
		uint64_t oid = vid_to_data_oid(vids[i], idx + i);
		int policy, copies, d = 1, p;

		lost[i] = false;
		if (!vids[i])
			continue;
		policy = get_vdi_copy_policy(vids[i]);
		if (policy) {
			ec_policy_to_dp(policy, &d, &p);
			copies = d + p;
		} else
			copies = min(get_vdi_copy_number(vids[i]),
				     vinfo->nr_zones);
		needed[i] = d;
		oid_to_vnodes(oid, &vinfo->vroot, copies, vnodes);
		for (int c = 0; c < copies; c++) {
			struct lbas_node *n = NULL;

			if (!vnodes[c])
				continue;
			for (int j = 0; j < nr_nodes; j++)
				if (nodes[j].node == vnodes[c]->node)
					n = &nodes[j];
			if (!n) {
				n = &nodes[nr_nodes++];
				n->node = vnodes[c]->node;
				n->oids = xmalloc(nr * sizeof(*n->oids));
			}
			n->oids[n->nr++] = oid;
			present[i]++;
		}
	}

	for (int j = 0; j < nr_nodes && ret == SD_RES_SUCCESS; j++) {
		struct lbas_node *n = &nodes[j];
		struct sd_req hdr;
		struct sd_rsp *rsp = (struct sd_rsp *)&hdr;

		/* the missing ones come back in the same buffer */
		sd_init_req(&hdr, SD_OP_OIDS_EXIST);
		hdr.flags = SD_FLAG_CMD_WRITE | SD_FLAG_CMD_PIGGYBACK;
		hdr.data_length = n->nr * sizeof(*n->oids);
		ret = sheep_exec_req(&n->node->nid, &hdr, n->oids);
		if (ret < 0)
			ret = SD_RES_NETWORK_ERROR;
		if (ret == SD_RES_NO_OBJ) {
			uint32_t nr_missing = rsp->data_length /
				sizeof(*n->oids);

			for (uint32_t k = 0; k < nr_missing; k++)
				present[data_oid_to_idx(n->oids[k]) - idx]--;
			ret = SD_RES_SUCCESS;
		}
	}
	for (uint32_t i = 0; i < nr; i++)
		lost[i] = vids[i] && present[i] < needed[i];

	for (int j = 0; j < nr_nodes; j++)
		free(nodes[j].oids);
	free(nodes);
	free(present);
	free(needed);
	put_vnode_info(vinfo);
	return ret;
}

/*
 * Whether the replica locations a scan looked at are still valid: not
 * while the objects move to other nodes in a recovery, where they may be
 * missing on the nodes they belong to now, but not yet lost. Tell the
 * host to try again later then.
 */
static bool lbas_scan_valid(struct lbas_work *lw)
{
	return !nofuse_node_in_recovery() && sys_epoch() == lw->epoch;
}

static void lbas_work_fn(struct work *work)
{
	struct lbas_work *lw = container_of(work, struct lbas_work, work);
	struct ep_qe *qe = lw->qe;
	struct nofuse_namespace *ns = lw->ns;
	uint32_t vid = uatomic_read(&ns->vid);
	uint64_t blocks_per_obj = SD_DATA_OBJ_SIZE / ns->blksize;
	uint32_t idx = lw->slba / blocks_per_obj;
	uint32_t idx_end = DIV_ROUND_UP(lw->elba, blocks_per_obj);
	struct lbas_list list = {
		.hdr = qe->data,
		.max_descs = (lw->len - sizeof(*list.hdr)) /
			sizeof(list.hdr->descs[0]),
	};
	uint32_t *vids = NULL;
	bool *lost = NULL;
	int ret, status = NVME_SC_SUCCESS;

	memset(qe->data, 0, lw->len);
	if (lw->atype == NVME_LBA_STATUS_ATYPE_TRACKED)
		goto out;

	vids = xmalloc(LBAS_IDX_CHUNK * sizeof(*vids));
	lost = xmalloc(LBAS_IDX_CHUNK * sizeof(*lost));
	while (idx < idx_end && !list.full) {
		uint32_t nr = min(idx_end - idx, (uint32_t)LBAS_IDX_CHUNK);

		ret = sd_read_object(vid_to_vdi_oid(vid), (char *)vids,
				     nr * sizeof(*vids),
				     data_vid_offset(idx));
		if (ret != SD_RES_SUCCESS) {
			ctrl_err(qe->ep, "get lba status: failed to read the "
				 "inode of VDI %"PRIx32": %s", vid,
				 sd_strerror(ret));
			status = sd_res_to_nvme_status(ret);
			goto out;
		}
		if (lw->atype == NVME_LBA_STATUS_ATYPE_SCAN) {
			ret = lbas_scan_chunk(vids, idx, nr, lost);
			if (!lbas_scan_valid(lw)) {
				ctrl_info(qe->ep, "get lba status: recovery "
					  "during the scan of VDI %"PRIx32,
					  vid);
				status = NVME_SC_NS_NOT_READY;
				goto out;
			}
			if (ret != SD_RES_SUCCESS) {
				ctrl_err(qe->ep, "get lba status: failed to "
					 "check the objects of VDI %"PRIx32
					 ": %s", vid, sd_strerror(ret));
				status = sd_res_to_nvme_status(ret);
				goto out;
			}
		}
		for (uint32_t i = 0; i < nr && !list.full; i++, idx++) {
			uint64_t slba = max(lw->slba, idx * blocks_per_obj);
			uint64_t elba = min(lw->elba,
					    (idx + 1) * blocks_per_obj);
			uint8_t lbars = NVME_LBA_STATUS_LBARS_ALLOCATED;

			if (!vids[i])
				continue;
			if (lw->atype == NVME_LBA_STATUS_ATYPE_SCAN) {
				/* a lost object reads as zero */
				if (!lost[i])
					continue;
				lbars = NVME_LBA_STATUS_LBARS_MAY_ERR;
			}
			lbas_add(&list, slba, elba, lbars);
		}
	}
out:
	free(vids);
	free(lost);
	list.hdr->nlsd = htole32(list.nr_descs);
	list.hdr->cmpc = list.full ? NVME_LBA_STATUS_CMPC_INCOMPLETE :
		NVME_LBA_STATUS_CMPC_COMPLETE;
	qe->async_status = status;
	ctrl_info(qe->ep, "get lba status: nsid %u atype %#x slba %"PRIu64
		  " elba %"PRIu64": %u descriptors%s, status %#x", ns->nsid,
		  lw->atype, lw->slba, lw->elba, list.nr_descs,
		  list.full ? " (incomplete)" : "", status);
}

static void lbas_work_done(struct work *work)
{
	struct lbas_work *lw = container_of(work, struct lbas_work, work);

	put_namespace(lw->ns);
	queue_defer_qe(lw->qe->ep, lw->qe);
	free(lw);
}

int handle_get_lba_status_complete(struct nofuse_queue *ep, struct ep_qe *qe)
{
	int ret;

	if (qe->async_status != NVME_SC_SUCCESS) {
		set_response(&qe->resp, qe->ccid, qe->async_status);
		return ep->ops->send_rsp(ep, qe, &qe->resp);
	}
	ret = ep->ops->rma_write(ep, qe, qe->data, qe->data_addr,
				 qe->data_len, qe->data_key, qe->data_mr);
	if (ret)
		ctrl_err(ep, "get lba status: tag %#x rma_write failed with "
			 "error %d", qe->tag, ret);
	return ret;
}

static int handle_get_lba_status(struct nofuse_queue *ep, struct ep_qe *qe,
				 struct nvme_command *cmd)
{
	uint32_t nsid = le32toh(cmd->common.nsid);
	uint64_t slba = le32toh(cmd->common.cdw10) |
		(uint64_t)le32toh(cmd->common.cdw11) << 32;
	uint64_t len = 4 * ((uint64_t)le32toh(cmd->common.cdw12) + 1);
	uint32_t cdw13 = le32toh(cmd->common.cdw13);
	uint8_t atype = cdw13 >> 24;
	uint16_t rl = cdw13 & 0xffff;
	struct nofuse_namespace *ns;
	struct lbas_work *lw;
	uint64_t nsze, elba;

	ctrl_info(ep, "nsid %u tag %#x ccid %#x get lba status atype %#x "
		  "slba %"PRIu64" rl %u len %"PRIu64, nsid, qe->tag, qe->ccid,
		  atype, slba, rl, len);

	if (atype != NVME_LBA_STATUS_ATYPE_ALLOCATED &&
	    atype != NVME_LBA_STATUS_ATYPE_SCAN &&
	    atype != NVME_LBA_STATUS_ATYPE_TRACKED)
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	if (len > qe->data_len)
		len = qe->data_len;
	if (len < sizeof(struct nvme_lba_status))
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;

	ns = lookup_namespace(ep->ctrl, nsid);
	if (!ns)
		return NVME_SC_INVALID_NS | NVME_SC_DNR;
	if (!ns->registered) {
		put_namespace(ns);
		return NVME_SC_NS_NOT_READY;
	}
	/* A Range Length of 0 means up to the end of the namespace */
	nsze = (uint64_t)ns->size / ns->blksize;
	elba = rl ? slba + rl : nsze;
	if (slba >= nsze || elba > nsze) {
		put_namespace(ns);
		return NVME_SC_LBA_RANGE | NVME_SC_DNR;
	}

	lw = xzalloc(sizeof(*lw));
	lw->qe = qe;
	lw->ns = ns;
	lw->epoch = sys_epoch();
	lw->atype = atype;
	/* no scan during a recovery, see lbas_scan_valid() */
	if (atype == NVME_LBA_STATUS_ATYPE_SCAN && !lbas_scan_valid(lw)) {
		put_namespace(ns);
		free(lw);
		return NVME_SC_NS_NOT_READY;
	}
	lw->slba = slba;
	lw->elba = elba;
	lw->len = len;
	qe->data_len = len;
	qe->opcode = nvme_admin_get_lba_status;
	qe->async_status = NVME_SC_SUCCESS;
	lw->work.fn = lbas_work_fn;
	lw->work.done = lbas_work_done;
	queue_work(sys->nvmet_lbas_wqueue, &lw->work);
	return -EINPROGRESS;
}

/* Reservation Report, from the reservation of the VDI on this node */
static int handle_resv_report(struct nofuse_queue *ep, struct ep_qe *qe,
			      struct nvme_command *cmd)
{
	uint32_t nsid = le32toh(cmd->common.nsid);
	uint32_t cdw10 = le32toh(cmd->common.cdw10);
	uint32_t cdw11 = le32toh(cmd->common.cdw11);
	uint64_t len = 4 * ((uint64_t)cdw10 + 1);
	struct nvme_reservation_status_ext *data = qe->data;
	struct nvme_registered_ctrl_ext *eds = data->regctl_eds;
	struct nofuse_namespace *ns;
	struct vdi_resv_state rs;
	int ret;

	ns = lookup_namespace(ep->ctrl, nsid);
	if (!ns)
		return NVME_SC_INVALID_NS | NVME_SC_DNR;
	if (!ns->registered) {
		put_namespace(ns);
		return NVME_SC_NS_NOT_READY;
	}
	ret = vdi_resv_get(ns->vid, &rs);
	if (ret == SD_RES_SUCCESS && !rs.loaded) {
		ns_resv_load(ns);
		ret = SD_RES_AGAIN;
	}
	put_namespace(ns);
	if (ret == SD_RES_AGAIN)
		return NVME_SC_NS_NOT_READY;
	if (ret != SD_RES_SUCCESS)
		return sd_res_to_nvme_status(ret);

	/* the Host Identifiers are 128 bit, see id.ctratt */
	if (!(cdw11 & NVME_EXTENDED_DATA_STRUCT))
		return NVME_SC_HOST_ID_INCONSIST | NVME_SC_DNR;
	if (len > qe->data_len)
		len = qe->data_len;
	if (len < sizeof(*data))
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;

	memset(data, 0, len);
	data->gen = htole32(rs.gen);
	data->rtype = rs.rtype;
	data->ptpls = rs.ptpl;
	data->regctl[0] = rs.nr_regs & 0xff;
	data->regctl[1] = rs.nr_regs >> 8;
	for (int i = 0; i < rs.nr_regs; i++, eds++) {
		if ((uint8_t *)(eds + 1) > (uint8_t *)data + len)
			break;
		/* the registrants are hosts, not controllers */
		eds->cntlid = htole16(NVME_CNTLID_DYNAMIC);
		eds->rcsts = resv_is_holder(&rs, i) ? 1 : 0;
		eds->rkey = htole64(rs.reg[i].rkey);
		memcpy(eds->hostid, rs.reg[i].hostid, sizeof(eds->hostid));
	}

	ctrl_info(ep, "nsid %u tag %#x ccid %#x reservation report gen %u "
		  "rtype %u regs %u", nsid, qe->tag, qe->ccid, rs.gen,
		  rs.rtype, rs.nr_regs);

	qe->data_pos = 0;
	ret = ep->ops->rma_write(ep, qe, qe->data, qe->data_addr, len,
				 qe->data_key, qe->data_mr);
	if (ret)
		ctrl_err(ep, "resv: rma_write failed with error %d", ret);
	return ret;
}

int handle_request(struct nofuse_queue *ep, struct ep_qe *qe,
		   struct nvme_command *cmd)
{
	uint8_t sgl_type = cmd->common.dptr.sgl.type;
	uint64_t addr;
	uint32_t len, key;
	int ret;

	if ((sgl_type >> 4) == NVME_KEY_SGL_FMT_DATA_DESC) {
		qe->data_addr = le64toh(cmd->common.dptr.ksgl.addr);
		qe->data_len = get_unaligned_le24(cmd->common.dptr.ksgl.length);
		qe->data_key = get_unaligned_le32(cmd->common.dptr.ksgl.key);
	} else if ((sgl_type >> 4) == NVME_SGL_FMT_DATA_DESC) {
		qe->data_addr = le64toh(cmd->common.dptr.sgl.addr);
		qe->data_len = le32toh(cmd->common.dptr.sgl.length);
		qe->data_key = 0;
	} else if ((sgl_type >> 4) == NVME_TRANSPORT_SGL_DATA_DESC) {
		qe->data_addr = 0;
		qe->data_len = le32toh(cmd->common.dptr.sgl.length);
		qe->data_key = 0;
	} else {
		ctrl_err(ep, "invalid SGL format %d", sgl_type >> 4);
		ret = NVME_SC_SGL_INVALID_TYPE | NVME_SC_DNR;
		goto out_rsp;
	}

	/*
	 * Guard against a host ignoring the advertised MDTS (or a
	 * corrupted/malicious SGL length): qe->data is sized to
	 * NVMF_MDTS_SIZE (RDMA) or malloc()ed to this exact length (TCP),
	 * so anything bigger must be rejected here rather than overrunning
	 * it in handle_read()/handle_write()/handle_dsm().
	 */
	if (qe->data_len > ep->mdts) {
		ctrl_err(ep, "data length %"PRIu64" exceeds mdts %d",
			 qe->data_len, ep->mdts);
		ret = NVME_SC_INVALID_FIELD | NVME_SC_DNR;
		goto out_rsp;
	}

	kato_reset_counter(ep->ctrl);

	if (cmd->common.opcode != nvme_fabrics_command) {
		ret = check_ctrl_status(ep, cmd);
		if (ret)
			goto out_rsp;
	}

	if (cmd->common.opcode == nvme_fabrics_command) {
		switch (cmd->fabrics.fctype) {
		case nvme_fabrics_type_property_set:
			ret = handle_property_set(ep, qe, cmd);
			break;
		case nvme_fabrics_type_property_get:
			ret = handle_property_get(ep, qe, cmd);
			break;
		case nvme_fabrics_type_connect:
			ret = handle_connect(ep, qe, cmd);
			break;
#ifdef HAVE_CRYPTO
		case nvme_fabrics_type_auth_send:
			ret = handle_auth_send(ep, qe, cmd);
			break;
		case nvme_fabrics_type_auth_receive:
			ret = handle_auth_receive(ep, qe, cmd);
			if (ret == NVME_SC_SUCCESS)
				return 0;
			break;
#endif
		default:
			ctrl_err(ep, "unknown fctype %d", cmd->fabrics.fctype);
			ret = NVME_SC_INVALID_OPCODE | NVME_SC_DNR;
		}
	} else if (ep->qid != 0) {
		if (cmd->common.opcode == nvme_cmd_read) {
			ret = handle_read(ep, qe, cmd);
			if (!ret)
				return 0;
		} else if (cmd->common.opcode == nvme_cmd_write) {
			ret = handle_write(ep, qe, cmd);
			if (!ret)
				return 0;
		} else if (cmd->common.opcode == nvme_cmd_dsm) {
			ret = handle_dsm(ep, qe, cmd);
			if (!ret)
				return 0;
		} else if (cmd->common.opcode == nvme_cmd_write_zeroes) {
			ret = handle_write_zeroes(ep, qe, cmd);
			if (!ret)
				return 0;
		} else if (cmd->common.opcode == nvme_cmd_flush) {
			ret = handle_flush(ep, qe, cmd);
			if (!ret)
				return 0;
		} else if (is_resv_cmd(cmd->common.opcode)) {
			ret = handle_resv(ep, qe, cmd);
			if (!ret)
				return 0;
		} else if (cmd->common.opcode == nvme_cmd_resv_report) {
			ret = handle_resv_report(ep, qe, cmd);
			if (!ret)
				return 0;
		} else {
			ctrl_err(ep, "unknown nvme I/O opcode %d",
				  cmd->common.opcode);
			ret = NVME_SC_INVALID_OPCODE | NVME_SC_DNR;
		}
	} else {
		/* qid == 0: admin command. */
		if (cmd->common.opcode == nvme_admin_identify) {
			ret = handle_identify(ep, qe, cmd);
			if (!ret)
				return 0;
		} else if (cmd->common.opcode == nvme_admin_keep_alive) {
			ctrl_info(ep, "tag %#x ccid %#x nvme_keep_alive",
				  qe->tag, qe->ccid);
			ret = 0;
		} else if (cmd->common.opcode == nvme_admin_get_log_page) {
			ret = handle_get_log_page(ep, qe, cmd, addr, len, key);
			if (!ret)
				return 0;
		} else if (cmd->common.opcode == nvme_admin_set_features) {
			ret = handle_set_features(ep, qe, cmd);
		} else if (cmd->common.opcode == nvme_admin_get_features) {
			ret = handle_get_features(ep, qe, cmd);
		} else if (cmd->common.opcode == nvme_admin_format_nvm) {
			ret = handle_format(ep, qe, cmd);
			if (ret == -EINPROGRESS)
				return 0;
		} else if (cmd->common.opcode == nvme_admin_get_lba_status &&
			   ep->ctrl->subsys->type == NVME_NQN_NVM) {
			ret = handle_get_lba_status(ep, qe, cmd);
			if (ret == -EINPROGRESS)
				return 0;
		} else if (cmd->common.opcode == nvme_admin_async_event) {
			ctrl_info(ep, "tag %#x ccid %#x nvme_async_event",
				  qe->tag, qe->ccid);
			qe->aen = true;
			return 0;
		} else {
			ctrl_err(ep, "unknown nvme admin opcode %d",
				 cmd->common.opcode);
			ret = NVME_SC_INVALID_OPCODE | NVME_SC_DNR;
		}
	}

	if (ret < 0) {
		if (ret != -EINPROGRESS)
			ctrl_err(ep, "handle_request error %d", ret);
		return ret;
	}
 out_rsp:
	set_response(&qe->resp, qe->ccid, ret);
	return ep->ops->send_rsp(ep, qe, &qe->resp);
}

int handle_data(struct nofuse_queue *ep, struct ep_qe *qe, int res)
{
	if (is_resv_cmd(qe->opcode))
		return handle_resv_data(ep, qe);
	return qe->ns->ops->ns_handle_qe(ep, qe, res);
}

int handle_aen(struct nofuse_queue *ep, struct ep_qe *qe)
{
	uint8_t type, level = NVME_AER_NOTICE;
	uint16_t log_page;
	uint32_t result, pending;

	if (!ep->ctrl)
		return 0;

	pending = aen_pending(ep);
	if (!pending)
		return 0;
	ctrl_info(ep, "aen pending %#x masked %#x",
		  ep->ctrl->aen_pending,
		  ep->ctrl->aen_masked);
	if (pending & NVME_AEN_CFG_NS_ATTR) {
		type = NVME_AER_NOTICE_NS_CHANGED;
		log_page = NVME_LOG_CHANGED_NS;
		ep->ctrl->aen_masked |= NVME_AEN_CFG_NS_ATTR;
	} else if (pending & NVME_AEN_CFG_ANA_CHANGE) {
		type = NVME_AER_NOTICE_ANA;
		log_page = NVME_LOG_ANA;
		ep->ctrl->aen_masked |= NVME_AEN_CFG_ANA_CHANGE;
	} else if (pending & NVME_AEN_CFG_DISC_CHANGE) {
		type = NVME_AER_NOTICE_DISC_CHANGED;
		log_page = NVME_LOG_DISC;
		ep->ctrl->aen_masked |= NVME_AEN_CFG_DISC_CHANGE;
	} else if (pending & NOFUSE_AEN_RESV) {
		/* an I/O command set specific event, see raise_resv_aen() */
		level = NVME_AER_CSS;
		type = NVME_AEN_RESV_LOG_PAGE_AVAILABLE;
		log_page = NVME_LOG_RESERVATION;
		ep->ctrl->aen_masked |= NOFUSE_AEN_RESV;
	} else {
		ctrl_info(ep, "invalid aen %#x", pending);
		ep->ctrl->aen_masked |= pending;
		return 0;
	}

	ctrl_info(ep, "send aen level %u type %u", level, type);

	set_response(&qe->resp, qe->ccid, NVME_SC_SUCCESS);
	result = level | type << 8 | log_page << 16;
	qe->resp.result.u32 = htole32(result);

	return ep->ops->send_rsp(ep, qe, &qe->resp);
}
