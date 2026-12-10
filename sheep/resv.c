/*
 * Copyright (C) 2026 SUSE LLC
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

/*
 * NVMe persistent reservations of a namespace, ie of the VDI behind it.
 *
 * The NVMe targets of all nodes serve a namespace, and the hosts send
 * their reservation commands to whichever of them they are connected to.
 * So the state lives in the VDI state of every node (struct
 * vdi_resv_state in struct vdi_state_entry, see vdi.c): the target which
 * gets a Reservation Register, Acquire or Release command sends it to all
 * nodes as the cluster operation SD_OP_VDI_RESV, and every node applies it
 * to its copy with resv_apply() below, in the same order.  As the outcome
 * only depends on the state and on the command, all nodes agree on it, and
 * the target returns the outcome of its own node to the host.  A node
 * joining gets the state with the checkpoint of the VDI state.
 *
 * Each target checks the I/O commands of a host against the state of its
 * own node (vdi_resv_check()).  The other nodes apply a change a bit later
 * than the one making it, and may still have commands of a preempted host
 * in flight which they let through before.  So once a Preempt (and Abort)
 * or a Clear is applied, the target waits for all nodes to have applied it
 * and to have completed the commands checked against the state before it
 * (SD_OP_VDI_RESV_DRAIN, see vdi_resv_drain()), before it completes the
 * command: once the host which preempted sees the completion, no command
 * of the preempted hosts gets to the VDI any more.  vdi_resv_state.seq
 * counts the changes of the state for that.
 *
 * A change may have to be notified to hosts (Reservation Notification log
 * page and AEN): resv_apply() returns the notifications, the same on every
 * node, and each node hands them to its own NVMe target, which notifies the
 * controllers of the hosts connected to it (nvmet_notify_resv()).  When the
 * NVMe target sends them follows the kernel target.
 *
 * Reservations persist through power loss (PTPL), ie through all nodes
 * stopping, if a host asked for it with the CPTPL field of a Register or
 * with the Reservation Persistence feature: the inode of the VDI keeps a
 * copy of the state (struct vdi_resv_record, at SD_RESV_RECORD_OFFSET of the
 * inode header).  SD_OP_VDI_RESV blocks the cluster, and its ->process_work()
 * on the node sending it writes the record changed by the command before any
 * node applies it (vdi_resv_persist()), so the records are written in the
 * order the changes are made, and the host only sees the completion once the
 * record is stored.  The record follows the namespace to the new working VDI
 * of a snapshot or a rollback, like the state does (see snapshot_vdi()), and
 * taking the VDI out of its ACL clears it.
 *
 * The state of a VDI starts out not loaded: before an NVMe target checks or
 * changes the reservation, it loads the record from the inode
 * (vdi_resv_load()), which sends it to all nodes as SD_RESV_LOAD.  The nodes
 * which have loaded it already ignore that, so the first one wins.  Without
 * PTPL the record is just dropped: the reservation starts out empty again.
 * A node joining gets the state, loaded or not, with the checkpoint.
 */

#include "sheep_priv.h"
#include "nvmet/nvme.h"

static bool resv_all_regs(uint8_t rtype)
{
	return rtype == NVME_PR_WRITE_EXCLUSIVE_ALL_REGS ||
		rtype == NVME_PR_EXCLUSIVE_ACCESS_ALL_REGS;
}

static int resv_find(const struct vdi_resv_state *rs, const uint8_t *hostid)
{
	for (int i = 0; i < rs->nr_regs; i++)
		if (!memcmp(rs->reg[i].hostid, hostid, 16))
			return i;
	return -1;
}

/*
 * Whether registrant 'i' holds the reservation.  For the 'all registrants'
 * types each registrant does.
 */
bool resv_is_holder(const struct vdi_resv_state *rs, int i)
{
	if (!rs->rtype || i < 0)
		return false;
	return resv_all_regs(rs->rtype) || i == rs->holder;
}

static void resv_notify(struct resv_events *ev, const uint8_t *hostid,
			uint8_t type)
{
	if (ev->nr >= ARRAY_SIZE(ev->ev))
		return;
	memcpy(ev->ev[ev->nr].hostid, hostid, 16);
	ev->ev[ev->nr].type = type;
	ev->nr++;
}

/* The reservation is released: notify the registrants but 'hostid' */
static void resv_notify_released(const struct vdi_resv_state *rs,
				 struct resv_events *ev, const uint8_t *hostid)
{
	for (int i = 0; i < rs->nr_regs; i++)
		if (memcmp(rs->reg[i].hostid, hostid, 16))
			resv_notify(ev, rs->reg[i].hostid,
				    NVME_PR_LOG_RESERVATION_RELEASED);
}

static int resv_add(struct vdi_resv_state *rs, const uint8_t *hostid,
		    uint64_t rkey)
{
	if (rs->nr_regs >= SD_MAX_RESV_REGISTRANTS)
		return SD_RES_RESV_FULL;
	memcpy(rs->reg[rs->nr_regs].hostid, hostid, 16);
	rs->reg[rs->nr_regs].rkey = rkey;
	rs->nr_regs++;
	return SD_RES_SUCCESS;
}

/*
 * Unregister registrant 'i'.  The reservation of the holder goes away with
 * it, except for the 'all registrants' types, which the others keep holding.
 */
static void resv_remove(struct vdi_resv_state *rs, int i,
			struct resv_events *ev)
{
	bool holder = resv_is_holder(rs, i);
	uint8_t rtype = rs->rtype, hostid[16];

	memcpy(hostid, rs->reg[i].hostid, sizeof(hostid));

	memmove(&rs->reg[i], &rs->reg[i + 1],
		(rs->nr_regs - i - 1) * sizeof(rs->reg[0]));
	rs->nr_regs--;
	memset(&rs->reg[rs->nr_regs], 0, sizeof(rs->reg[0]));

	if (resv_all_regs(rs->rtype)) {
		if (!rs->nr_regs)
			rs->rtype = 0;
		rs->holder = 0;
	} else if (holder) {
		rs->rtype = 0;
		rs->holder = 0;
	} else if (rs->rtype && i < rs->holder)
		rs->holder--;

	if (holder && (rtype == NVME_PR_WRITE_EXCLUSIVE_REG_ONLY ||
		       rtype == NVME_PR_EXCLUSIVE_ACCESS_REG_ONLY))
		resv_notify_released(rs, ev, hostid);
}

/*
 * Preempt the registrants with key 'prkey', except 'keep' if it isn't NULL,
 * for the host 'sender'.  Returns how many.
 */
static int resv_remove_by_key(struct vdi_resv_state *rs, uint64_t prkey,
			      const uint8_t *keep, const uint8_t *sender,
			      struct resv_events *ev)
{
	uint8_t hostid[16];
	int nr = 0;

	for (int i = 0; i < rs->nr_regs;) {
		if (rs->reg[i].rkey == prkey &&
		    (!keep || memcmp(rs->reg[i].hostid, keep, 16))) {
			memcpy(hostid, rs->reg[i].hostid, sizeof(hostid));
			resv_remove(rs, i, ev);
			if (memcmp(hostid, sender, 16))
				resv_notify(ev, hostid,
					    NVME_PR_LOG_REGISTRATION_PREEMPTED);
			nr++;
		} else
			i++;
	}
	return nr;
}

static void resv_set_holder(struct vdi_resv_state *rs, int i, uint8_t rtype)
{
	rs->rtype = rtype;
	rs->holder = i;
}

static int resv_register(struct vdi_resv_state *rs, const uint8_t *hostid,
			 const struct sd_req *req, struct resv_events *ev)
{
	int i = resv_find(rs, hostid);

	switch (req->resv.action) {
	case NVME_PR_REGISTER_ACT_REG:
		if (i >= 0)
			return rs->reg[i].rkey == req->resv.nkey ?
				SD_RES_SUCCESS : SD_RES_RESV_CONFLICT;
		return resv_add(rs, hostid, req->resv.nkey);
	case NVME_PR_REGISTER_ACT_UNREG:
		if (i < 0 ||
		    (!req->resv.iekey && rs->reg[i].rkey != req->resv.crkey))
			return SD_RES_RESV_CONFLICT;
		resv_remove(rs, i, ev);
		return SD_RES_SUCCESS;
	case NVME_PR_REGISTER_ACT_REPLACE:
		if (i >= 0) {
			if (!req->resv.iekey &&
			    rs->reg[i].rkey != req->resv.crkey)
				return SD_RES_RESV_CONFLICT;
			rs->reg[i].rkey = req->resv.nkey;
			return SD_RES_SUCCESS;
		}
		if (!req->resv.iekey)
			return SD_RES_RESV_CONFLICT;
		if (!req->resv.nkey)
			return SD_RES_INVALID_PARMS;
		return resv_add(rs, hostid, req->resv.nkey);
	default:
		return SD_RES_INVALID_PARMS;
	}
}

/*
 * Preempt: the action depends on PRKEY, not on whether the registrant
 * sending it holds the reservation (NVMe Base Specification 2.1, 8.1.22.7)
 */
static int resv_preempt(struct vdi_resv_state *rs, int i, uint8_t rtype,
			uint64_t prkey, struct resv_events *ev)
{
	uint8_t hostid[16], old_rtype = rs->rtype;

	memcpy(hostid, rs->reg[i].hostid, sizeof(hostid));

	if (!rs->rtype)
		return resv_remove_by_key(rs, prkey, NULL, hostid, ev) ?
			SD_RES_SUCCESS : SD_RES_RESV_CONFLICT;

	if (resv_all_regs(rs->rtype)) {
		if (prkey)
			return resv_remove_by_key(rs, prkey, NULL, hostid,
						  ev) ?
				SD_RES_SUCCESS : SD_RES_RESV_CONFLICT;
		/* take over the reservation, and unregister all others */
		for (int j = 0; j < rs->nr_regs;) {
			uint8_t other[16];

			if (!memcmp(rs->reg[j].hostid, hostid, 16)) {
				j++;
				continue;
			}
			memcpy(other, rs->reg[j].hostid, sizeof(other));
			resv_remove(rs, j, ev);
			resv_notify(ev, other,
				    NVME_PR_LOG_REGISTRATION_PREEMPTED);
		}
		resv_set_holder(rs, resv_find(rs, hostid), rtype);
		return SD_RES_SUCCESS;
	}

	if (prkey == rs->reg[rs->holder].rkey) {
		/*
		 * Take over the reservation first: unregistering the holder
		 * would end it.
		 */
		resv_set_holder(rs, i, rtype);
		resv_remove_by_key(rs, prkey, hostid, hostid, ev);
		resv_set_holder(rs, resv_find(rs, hostid), rtype);
		if (old_rtype != rtype)
			resv_notify_released(rs, ev, hostid);
		return SD_RES_SUCCESS;
	}

	if (!prkey)
		return SD_RES_INVALID_PARMS;
	return resv_remove_by_key(rs, prkey, NULL, hostid, ev) ?
		SD_RES_SUCCESS : SD_RES_RESV_CONFLICT;
}

static int resv_acquire(struct vdi_resv_state *rs, int i,
			const struct sd_req *req, struct resv_events *ev)
{
	uint8_t rtype = req->resv.rtype;

	switch (req->resv.action) {
	case NVME_PR_ACQUIRE_ACT_ACQUIRE:
		if (rs->rtype) {
			if (!resv_is_holder(rs, i) || rs->rtype != rtype)
				return SD_RES_RESV_CONFLICT;
			return SD_RES_SUCCESS;
		}
		resv_set_holder(rs, i, rtype);
		return SD_RES_SUCCESS;
	case NVME_PR_ACQUIRE_ACT_PREEMPT:
	case NVME_PR_ACQUIRE_ACT_PREEMPT_AND_ABORT:
		/*
		 * The commands of the preempted hosts aren't aborted, but
		 * the target waits for them to complete, see the top of the
		 * file.
		 */
		return resv_preempt(rs, i, rtype, req->resv.nkey, ev);
	default:
		return SD_RES_INVALID_PARMS;
	}
}

static int resv_release(struct vdi_resv_state *rs, int i,
			const struct sd_req *req, struct resv_events *ev)
{
	uint8_t hostid[16];

	memcpy(hostid, rs->reg[i].hostid, sizeof(hostid));
	switch (req->resv.action) {
	case NVME_PR_RELEASE_ACT_RELEASE:
		if (!resv_is_holder(rs, i))
			return SD_RES_SUCCESS;
		if (rs->rtype != req->resv.rtype)
			return SD_RES_RESV_CONFLICT;
		if (rs->rtype != NVME_PR_WRITE_EXCLUSIVE &&
		    rs->rtype != NVME_PR_EXCLUSIVE_ACCESS)
			resv_notify_released(rs, ev, hostid);
		rs->rtype = 0;
		rs->holder = 0;
		return SD_RES_SUCCESS;
	case NVME_PR_RELEASE_ACT_CLEAR:
		for (int j = 0; j < rs->nr_regs; j++)
			if (memcmp(rs->reg[j].hostid, hostid, 16))
				resv_notify(ev, rs->reg[j].hostid,
					    NVME_PR_LOG_RESERVATION_PREEMPTED);
		memset(rs->reg, 0, sizeof(rs->reg));
		rs->nr_regs = 0;
		rs->rtype = 0;
		rs->holder = 0;
		return SD_RES_SUCCESS;
	default:
		return SD_RES_INVALID_PARMS;
	}
}

/*
 * Apply the reservation command 'req' of the host 'hostid' to 'rs'.  Runs on
 * every node in the same order, see the top of the file.  Returns
 * SD_RES_SUCCESS, SD_RES_RESV_CONFLICT, SD_RES_INVALID_PARMS for an invalid
 * field, or SD_RES_RESV_FULL.  The notifications of the hosts go to '*ev'.
 */
int resv_apply(struct vdi_resv_state *rs, const uint8_t *hostid,
	       const struct sd_req *req, struct resv_events *ev)
{
	struct vdi_resv_state old = *rs;
	bool gen = false;
	int i, ret;

	ev->nr = 0;
	switch (req->resv.op) {
	case SD_RESV_REGISTER:
		/* 01b is reserved */
		if (req->resv.cptpl == 1 || req->resv.cptpl > 3)
			return SD_RES_INVALID_PARMS;
		ret = resv_register(rs, hostid, req, ev);
		/* the Change Persist Through Power Loss State field */
		if (ret == SD_RES_SUCCESS && req->resv.cptpl)
			rs->ptpl = req->resv.cptpl == 3;
		gen = true;
		break;
	case SD_RESV_SET_PTPL:
		rs->ptpl = !!req->resv.action;
		ret = SD_RES_SUCCESS;
		break;
	case SD_RESV_ACQUIRE:
	case SD_RESV_RELEASE:
		if (req->resv.iekey)
			return SD_RES_INVALID_PARMS;
		if (req->resv.op == SD_RESV_ACQUIRE &&
		    (req->resv.rtype < NVME_PR_WRITE_EXCLUSIVE ||
		     req->resv.rtype > NVME_PR_EXCLUSIVE_ACCESS_ALL_REGS))
			return SD_RES_INVALID_PARMS;
		i = resv_find(rs, hostid);
		if (i < 0 || rs->reg[i].rkey != req->resv.crkey)
			return SD_RES_RESV_CONFLICT;
		if (req->resv.op == SD_RESV_ACQUIRE) {
			ret = resv_acquire(rs, i, req, ev);
			gen = req->resv.action != NVME_PR_ACQUIRE_ACT_ACQUIRE;
		} else {
			ret = resv_release(rs, i, req, ev);
			gen = req->resv.action == NVME_PR_RELEASE_ACT_CLEAR;
		}
		break;
	default:
		return SD_RES_INVALID_PARMS;
	}

	if (ret != SD_RES_SUCCESS) {
		/* a failed command changes nothing */
		*rs = old;
		ev->nr = 0;
		return ret;
	}
	if (gen)
		rs->gen++;
	if (memcmp(&old, rs, sizeof(old)))
		rs->seq++;
	return SD_RES_SUCCESS;
}

/*
 * Whether the host 'hostid' may read resp. write the namespace (NVMe Base
 * Specification 2.1, 8.1.22.4)
 */
int resv_check(const struct vdi_resv_state *rs, const uint8_t *hostid,
	       bool write)
{
	int i;

	if (!rs->rtype)
		return SD_RES_SUCCESS;
	i = resv_find(rs, hostid);
	if (resv_is_holder(rs, i))
		return SD_RES_SUCCESS;

	switch (rs->rtype) {
	case NVME_PR_WRITE_EXCLUSIVE:
		return write ? SD_RES_RESV_CONFLICT : SD_RES_SUCCESS;
	case NVME_PR_EXCLUSIVE_ACCESS:
		return SD_RES_RESV_CONFLICT;
	case NVME_PR_WRITE_EXCLUSIVE_REG_ONLY:
	case NVME_PR_WRITE_EXCLUSIVE_ALL_REGS:
		return write && i < 0 ? SD_RES_RESV_CONFLICT : SD_RES_SUCCESS;
	case NVME_PR_EXCLUSIVE_ACCESS_REG_ONLY:
	case NVME_PR_EXCLUSIVE_ACCESS_ALL_REGS:
		return i < 0 ? SD_RES_RESV_CONFLICT : SD_RES_SUCCESS;
	default:
		return SD_RES_SUCCESS;
	}
}

/* Whether the change 'req' has to wait for the nodes, see the top */
bool resv_needs_drain(const struct sd_req *req)
{
	switch (req->resv.op) {
	case SD_RESV_ACQUIRE:
		return req->resv.action == NVME_PR_ACQUIRE_ACT_PREEMPT ||
			req->resv.action ==
			NVME_PR_ACQUIRE_ACT_PREEMPT_AND_ABORT;
	case SD_RESV_RELEASE:
		return req->resv.action == NVME_PR_RELEASE_ACT_CLEAR;
	case SD_RESV_REGISTER:
		/* unregistering lifts the access of a registrant */
		return req->resv.action != NVME_PR_REGISTER_ACT_REG;
	default:
		return false;
	}
}

/*
 * Drop the reservation, all registrants and the PTPL state, eg of a
 * namespace removed.  The record of the inode is cleared separately, see
 * cluster_alter_vdi_acl_work().
 */
void resv_reset(struct vdi_resv_state *rs)
{
	uint32_t seq = rs->seq;
	uint8_t loaded = rs->loaded;

	if (!rs->nr_regs && !rs->rtype && !rs->ptpl)
		return;
	memset(rs, 0, sizeof(*rs));
	rs->seq = seq + 1;
	rs->loaded = loaded;
}

static void resv_to_record(const struct vdi_resv_state *rs,
			   struct vdi_resv_record *rec)
{
	memset(rec, 0, sizeof(*rec));
	rec->magic = SD_RESV_RECORD_MAGIC;
	rec->gen = rs->gen;
	rec->rtype = rs->rtype;
	rec->holder = rs->holder;
	rec->nr_regs = rs->nr_regs;
	rec->ptpl = rs->ptpl;
	memcpy(rec->reg, rs->reg, sizeof(rec->reg));
}

/*
 * Load the reservation of the record 'rec' of the inode, ie of before all
 * nodes stopped, into 'rs' if it isn't loaded yet.  Runs on every node in the
 * same order (SD_RESV_LOAD).  Returns whether it changed 'rs'.
 */
bool resv_load(struct vdi_resv_state *rs, const struct vdi_resv_record *rec)
{
	if (rs->loaded)
		return false;

	rs->loaded = 1;
	rs->seq++;
	/* a garbled record or one without PTPL doesn't persist */
	if (rec->magic != SD_RESV_RECORD_MAGIC || !rec->ptpl ||
	    rec->nr_regs > SD_MAX_RESV_REGISTRANTS ||
	    (rec->rtype && rec->holder >= rec->nr_regs) ||
	    rec->rtype > NVME_PR_EXCLUSIVE_ACCESS_ALL_REGS)
		return true;

	rs->gen = rec->gen;
	rs->rtype = rec->rtype;
	rs->holder = rec->holder;
	rs->nr_regs = rec->nr_regs;
	rs->ptpl = rec->ptpl;
	memcpy(rs->reg, rec->reg, sizeof(rs->reg));
	return true;
}

static int resv_write_record(uint32_t vid, const struct vdi_resv_record *rec)
{
	int ret;

	ret = sd_write_object(vid_to_vdi_oid(vid), (char *)rec, sizeof(*rec),
			      SD_RESV_RECORD_OFFSET, false);
	if (ret != SD_RES_SUCCESS)
		sd_err("failed to store the reservation of VDI %"PRIx32": %s",
		       vid, sd_strerror(ret));
	return ret;
}

/*
 * Clear the record of the reservation of VDI 'vid', for the inode 'inode'
 * read before, if it has one: the VDIs of ACLs and member records use the
 * metadata for something else.
 */
worker_fn int vdi_resv_clear_record(uint32_t vid,
				    const struct sd_inode_header *inode)
{
	const struct vdi_resv_record *old =
		(const void *)((const char *)inode + SD_RESV_RECORD_OFFSET);
	struct vdi_resv_record rec = { };

	if (inode->vdi_flags & (SD_VDI_FLAG_ACL | SD_VDI_FLAG_MEMBER) ||
	    old->magic != SD_RESV_RECORD_MAGIC)
		return SD_RES_SUCCESS;
	return resv_write_record(vid, &rec);
}

/*
 * ->process_work() of SD_OP_VDI_RESV, on the node sending it, while the
 * cluster is blocked: store the reservation as the command 'req' of the host
 * 'hostid' changes it, before any node applies the command (see the top of
 * the file).  A command failing fails here already, on all nodes.
 */
worker_fn int vdi_resv_persist(const struct sd_req *req, const uint8_t *hostid)
{
	struct vdi_resv_state rs, old;
	struct vdi_resv_record rec;
	struct resv_events ev;
	int ret;

	if (req->resv.op == SD_RESV_LOAD)
		return SD_RES_SUCCESS;

	ret = vdi_resv_get(req->resv.vid, &rs);
	if (ret != SD_RES_SUCCESS)
		return ret;
	if (!rs.loaded) {
		/* see vdi_resv_change() */
		sd_warn("reservation of VDI %"PRIx32" isn't loaded",
			req->resv.vid);
		return SD_RES_AGAIN;
	}

	old = rs;
	ret = resv_apply(&rs, hostid, req, &ev);
	if (ret != SD_RES_SUCCESS)
		return ret;
	/* without PTPL a power loss drops the reservation anyway */
	if ((!rs.ptpl && !old.ptpl) || rs.seq == old.seq)
		return SD_RES_SUCCESS;

	resv_to_record(&rs, &rec);
	ret = resv_write_record(req->resv.vid, &rec);
	return ret == SD_RES_SUCCESS ? ret : SD_RES_VDI_WRITE;
}

/*
 * Load the reservation of VDI 'vid' from its inode on all nodes, unless it is
 * already, see the top of the file.
 */
worker_fn int vdi_resv_load(uint32_t vid)
{
	struct vdi_resv_state rs;
	struct vdi_resv_record rec;
	struct sd_req hdr;
	int ret;

	ret = vdi_resv_get(vid, &rs);
	if (ret != SD_RES_SUCCESS || rs.loaded)
		return ret;

	ret = sd_read_object(vid_to_vdi_oid(vid), (char *)&rec, sizeof(rec),
			     SD_RESV_RECORD_OFFSET);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to read the reservation of VDI %"PRIx32": %s",
		       vid, sd_strerror(ret));
		return ret;
	}

	sd_init_req(&hdr, SD_OP_VDI_RESV);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(rec);
	hdr.resv.vid = vid;
	hdr.resv.op = SD_RESV_LOAD;
	ret = exec_local_req(&hdr, &rec);
	if (ret != SD_RES_SUCCESS)
		sd_err("failed to load the reservation of VDI %"PRIx32": %s",
		       vid, sd_strerror(ret));
	return ret;
}

/* Whether reservation change 'a' is at or after 'b' */
static bool resv_seq_after_eq(uint32_t a, uint32_t b)
{
	return (int32_t)(a - b) >= 0;
}

#define RESV_DRAIN_TIMEOUT 30 /* seconds */

/*
 * Make the reservation change 'req' of the host 'hostid' on all nodes, and
 * for a change which takes access away from a host, wait for the nodes to
 * stop its commands, see the top of the file.  Called by the NVMe target
 * from a worker.  Returns the outcome of the command.
 */
worker_fn int vdi_resv_change(const struct sd_req *req, const uint8_t *hostid)
{
	struct vdi_resv_state rs;
	struct vnode_info *vinfo;
	struct sd_req hdr = *req;
	struct sd_node *n;
	int ret;

	ret = vdi_resv_load(req->resv.vid);
	if (ret != SD_RES_SUCCESS)
		return ret;

	hdr.opcode = SD_OP_VDI_RESV;
	hdr.proto_ver = SD_SHEEP_PROTO_VER;
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = 16;
	ret = exec_local_req(&hdr, (void *)hostid);
	if (ret != SD_RES_SUCCESS || !resv_needs_drain(req))
		return ret;

	/* the change is applied on this node, so this is it or a later one */
	if (vdi_resv_get(req->resv.vid, &rs) != SD_RES_SUCCESS)
		return SD_RES_SUCCESS;

	vinfo = get_vnode_info();
	if (!vinfo)
		return SD_RES_SUCCESS;
	rb_for_each_entry(n, &vinfo->nroot, rb) {
		int err;

		sd_init_req(&hdr, SD_OP_VDI_RESV_DRAIN);
		hdr.resv_drain.vid = req->resv.vid;
		hdr.resv_drain.seq = rs.seq;
		err = sheep_exec_req(&n->nid, &hdr, NULL);
		/*
		 * A node we can't reach is about to be left out of the
		 * cluster, and its targets with it.
		 */
		if (err < 0)
			sd_warn("can't drain the commands of VDI %"PRIx32
				" on %s: %s", req->resv.vid, node_to_str(n),
				strerror(-err));
		else if (err != SD_RES_SUCCESS) {
			sd_err("failed to drain the commands of VDI %"PRIx32
			       " on %s: %s", req->resv.vid, node_to_str(n),
			       sd_strerror(err));
			ret = err;
		}
	}
	put_vnode_info(vinfo);
	return ret;
}

/*
 * SD_OP_VDI_RESV_DRAIN: wait for this node to have applied the change 'seq'
 * of the reservation of VDI 'vid', and for its NVMe target to complete the
 * commands it checked against the reservation before.
 */
worker_fn int vdi_resv_drain(uint32_t vid, uint32_t seq)
{
	struct vdi_resv_state rs;
	int ret, ms;

	for (ms = 0; ms < RESV_DRAIN_TIMEOUT * 1000; ms += 10) {
		ret = vdi_resv_get(vid, &rs);
		if (ret != SD_RES_SUCCESS)
			return ret;
		if (resv_seq_after_eq(rs.seq, seq))
			break;
		usleep(10000);
	}
	if (!resv_seq_after_eq(rs.seq, seq)) {
		sd_err("reservation change %"PRIu32" of VDI %"PRIx32
		       " didn't arrive, at %"PRIu32, seq, vid, rs.seq);
		return SD_RES_AGAIN;
	}
#ifdef HAVE_NVMET
	return nvmet_resv_drain(vid, seq, RESV_DRAIN_TIMEOUT * 1000 - ms);
#else
	return SD_RES_SUCCESS;
#endif
}
