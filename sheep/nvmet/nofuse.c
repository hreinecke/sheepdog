/* SPDX-License-Identifier: DUAL GPL-2.0/BSD */
/*
 * nofuse.c
 * NVME-over-TCP userspace daemon
 *
 * Copyright (c) 2024 Hannes Reinecke <hare@suse.de>. All rights reserved.
 *
 * Based on nvme-dem (https://github.com/linux-nvme/nvme-dem/src/endpoint)
 * Copyright (c) 2017-2019 Intel Corporation, Inc. All rights reserved.
 */

#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/eventfd.h>
#include <poll.h>
#include <fcntl.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <getopt.h>

#include "sheep_priv.h"
#include "nofuse.h"
#include "ops.h"
#include "tls.h"

#ifdef HAVE_KEYUTILS
#include <keyutils.h>
#endif

unsigned long genctr;

/*
 * nvmet state:
 * 0: starting up
 * 1: running
 * 2: stopping; nofuse_main() and the port threads are shutting down
 * 3: stopped; nofuse_main() is done (see nofuse_exit())
 */
unsigned long stopped;

#ifdef HAVE_RDMA
bool rdma_debug = true;
#endif
bool tcp_debug = true;
bool cmd_debug = true;
bool port_debug = true;

struct nofuse_context {
	struct rb_root ns_root;
	struct sd_mutex ns_lock;
	struct rb_root subsys_root;
	struct sd_mutex subsys_lock;
	sd_thread_t thread;
	int event_evtfd;
	struct list_head event_list;
	struct sd_mutex event_lock;
	int tls_keyring;
	unsigned int portid;
	uatomic_bool in_recovery;
	/*
	 * Set while the subsystems are not scanned yet as this sheep has not
	 * joined a formatted cluster (see scan_subsystems()), or while
	 * register_subsystems() could not read all ACL and namespace inodes;
	 * process_node_event() then scans again.  Only used by the nofuse
	 * thread.
	 */
	bool rescan_subsystems;
};

struct nofuse_context *this_ctx;

/*
 * Map the NVMe port described in the io_* fields of a node_id to the NVMe
 * transport type; *tsas is set to the transport specific mode, or NULL.
 */
static uint8_t nid_to_nvme_transport(const struct node_id *nid,
				     const char **tsas)
{
	*tsas = NULL;
	if (!transport_type_is_rdma(nid->io_type)) {
		if (nid->io_flags & IO_TRANSPORT_FLAGS_TLS)
			*tsas = "tls1.3";
		return NVMF_TRTYPE_TCP;
	}
	if (nid->io_type != IO_TRANSPORT_TYPE_RDMA)
		*tsas = transport_type_to_str(nid->io_type);
	return NVMF_TRTYPE_RDMA;
}

enum nofuse_event_type {
	NOFUSE_EVENT_ACL_CHANGE,
	NOFUSE_EVENT_NODE_CHANGE,
	NOFUSE_EVENT_MEMBER_CHANGE,
	NOFUSE_EVENT_SUBSYS_REMOVE,
	NOFUSE_EVENT_VDI_DELETE,
	NOFUSE_EVENT_RESV,
	NOFUSE_EVENT_NS_CHANGE,
};

/* Queued via nvmet_notify_acl_change(), drained by nofuse_main()'s loop. */
struct nofuse_event {
	struct list_node node;
	enum nofuse_event_type type;
	/* NOFUSE_EVENT_NODE_CHANGE: the node which joined or left */
	struct sd_node sd_node;
	bool joined;
	uint32_t vid;
	uint32_t old_acl;
	uint32_t new_acl;
	/* NOFUSE_EVENT_RESV */
	struct resv_events resv;
	/* NOFUSE_EVENT_SUBSYS_REMOVE: the cluster was formatted */
	bool formatted;
};

static int subsys_cmp(const struct nofuse_subsystem *a,
		      const struct nofuse_subsystem *b)
{
	return intcmp(a->id, b->id);
}

/* Must be called with subsys_lock held, returns no reference */
static struct nofuse_subsystem *__lookup_subsystem_by_id(uint32_t subsys_id)
{
	struct nofuse_subsystem key = { .id = subsys_id };

	return rb_search(&this_ctx->subsys_root, &key, rb, subsys_cmp);
}

/* Returns a reference to the subsystem, drop it with put_subsystem() */
struct nofuse_subsystem *lookup_subsystem_by_id(uint32_t subsys_id)
{
	struct nofuse_subsystem *subsys;

	sd_mutex_lock(&this_ctx->subsys_lock);
	subsys = __lookup_subsystem_by_id(subsys_id);
	if (subsys)
		refcount_inc(&subsys->refcnt);
	sd_mutex_unlock(&this_ctx->subsys_lock);
	return subsys;
}

void put_subsystem(struct nofuse_subsystem *subsys)
{
	if (refcount_dec(&subsys->refcnt))
		return;
	sd_debug("free subsystem '%s' (%06x)", subsys->nqn, subsys->id);
	free(subsys->inode);
	sd_destroy_mutex(&subsys->inode_lock);
	sd_destroy_mutex(&subsys->cntlid_mutex);
	free(subsys);
}

int subsys_alloc_cntlid(struct nofuse_subsystem *subsys, uint16_t *cntlid)
{
	unsigned int c;
	int ret = 0;

	if (*cntlid == 0xFFFF) {
		/* cntlid_max is inclusive, but find_next_zero_bit()'s
		 * size argument is an exclusive bound. */
		c = find_next_zero_bit(subsys->cntlid_map,
				       subsys->cntlid_max + 1,
				       subsys->cntlid_min);
		if (c <= subsys->cntlid_max) {
			atomic_set_bit(c, subsys->cntlid_map);
			*cntlid = c;
		} else
			ret = -EBUSY;
	} else if (!test_bit(*cntlid, subsys->cntlid_map))
		ret = -EINVAL;

	return ret;
}

void subsys_dealloc_cntlid(struct nofuse_subsystem *subsys,
			   uint16_t cntlid)
{
	atomic_clear_bit(cntlid, subsys->cntlid_map);
}

/*
 * Returns a reference to the subsystem, drop it with put_subsystem().
 * subsys_root is sorted by subsystem ID, so walk it.
 */
struct nofuse_subsystem *lookup_subsystem_by_nqn(const char *nqn)
{
	struct nofuse_subsystem *subsys, *found = NULL;

	sd_mutex_lock(&this_ctx->subsys_lock);
	rb_for_each_entry(subsys, &this_ctx->subsys_root, rb) {
		if (!strcmp(subsys->nqn, nqn)) {
			refcount_inc(&subsys->refcnt);
			found = subsys;
			break;
		}
	}
	sd_mutex_unlock(&this_ctx->subsys_lock);
	return found;
}

static inline int ns_cmp(const struct nofuse_namespace *a,
			 const struct nofuse_namespace *b)
{
	int cmp = intcmp(a->subsys_id, b->subsys_id);
	if (cmp != 0)
		return cmp;
	return intcmp(a->nsid, b->nsid);
}

/* Returns a reference to the namespace, drop it with put_namespace() */
struct nofuse_namespace *lookup_namespace(struct nofuse_ctrl *ctrl,
					  uint32_t nsid)
{
	struct nofuse_namespace key = {
		.subsys_id = ctrl->subsys->id,
		.nsid = nsid,
	};
	struct nofuse_namespace *ns;

	sd_mutex_lock(&this_ctx->ns_lock);
	ns = rb_search(&this_ctx->ns_root, &key, rb, ns_cmp);
	if (ns)
		refcount_inc(&ns->refcnt);
	sd_mutex_unlock(&this_ctx->ns_lock);

	return ns;
}

/*
 * The number of zones, which is the number of ANA groups as the ANA group of
 * a namespace is the zone of the first vnode of its VDI object.
 */
static int cluster_nr_zones(void)
{
	struct vnode_info *vinfo = get_vnode_info();
	int nr_zones = vinfo ? vinfo->nr_zones : 0;

	put_vnode_info(vinfo);
	return nr_zones;
}

static void update_disc_ports(void)
{
	unsigned long gen = uatomic_add_return(&genctr, 1);
	struct nofuse_subsystem *disc_subsys;

	sd_debug("discovery log generation %lu", gen);

	/* ACL VDI IDs are never 0, so the discovery subsystem uses ID 0 */
	disc_subsys = lookup_subsystem_by_id(0);
	if (disc_subsys) {
		raise_disc_changed_aen(disc_subsys);
		put_subsystem(disc_subsys);
	}
}

/* Take or release the shared lock nvmet holds on VDI 'vid' of ACL 'acl' */
static int lock_vdi(uint32_t vid, uint32_t acl, bool unregister)
{
	int ret;
	struct sd_req req;
	char *buf;

	sd_debug("%sregister VDI %"PRIx32, unregister ? "un" : "", vid);
	buf = xzalloc(sizeof(struct node_id));
	memcpy(buf, &sys->this_node.nid, sizeof(struct node_id));
	sd_init_req(&req, unregister ?
		    SD_OP_UNREGISTER_VDI : SD_OP_REGISTER_VDI);
	req.vdi_lock.vid = vid;
	req.vdi_lock.acl = acl;
	req.data_length = sizeof(struct node_id);
	req.flags = SD_FLAG_CMD_WRITE;

	ret = sheep_exec_req(&sys->this_node.nid, &req, buf);
	if (ret < 0) {
		sd_warn("Failed to exec %s: %s",
			unregister ?
			"SD_OP_UNREGISTER_VDI" : "SD_OP_REGISTER_VDI",
			strerror(-ret));
		free(buf);
		return ret;
	}

	if (ret != SD_RES_SUCCESS) {
		sd_err("Failed to %sregister VDI '%06x': %s",
		       unregister ? "un" : "",
		       vid, sd_strerror(ret));
		ret = -ECOMM;
	} else
		ret = 0;
	free(buf);
	return ret;
}

static int register_vdi(struct nofuse_namespace *ns, bool unregister)
{
	return lock_vdi(ns->vid, ns->subsys_id, unregister);
}

/*
 * A write to this VDI's inode or data objects can come back with
 * SD_RES_INODE_INVALIDATED: another node sharing this VDI (nofuse
 * exposes the same VDI through every sheep node for NVMe multipath)
 * created a data object of its own and invalidated our cached inode
 * via the cluster-wide coherence protocol (sheep/vdi.c,
 * invalidate_other_nodes()/is_refresh_required()). The protocol
 * requires re-reading the whole inode (a "refresh read": the VDI
 * object, offset 0, length exactly covering the full data_vdi_id[]
 * array -- see is_inode_refresh_req() in sheep/gateway.c) before
 * retrying; that read both clears our invalidated state
 * (validate_myself()) and gives us the current data_vdi_id[] map.
 *
 * The refresh read is asynchronous (sd_read_object_async()):
 * vdi_submit_write()/vdi_submit_read() kick it off in the background
 * and immediately fail the *current* command with
 * NVME_SC_CTRL_PATH_ERROR, rather than blocking ep->pthread on the
 * cluster round-trip or retrying inline. NVMe-oF hosts retry a command
 * that comes back with a path error on their own, so the retry simply
 * arrives as a brand new command: by the time it does, the refresh
 * has very likely already landed, and the command either succeeds
 * outright or, if the refresh (or another one, under contention) is
 * still in flight, fails the same way and gets retried again.
 */

static void issue_refresh_read(struct nofuse_namespace *ns);

/* Request completion callback, see exec_local_req_cb() */
static void refresh_inode_done(struct request *req)
{
	struct nofuse_namespace *ns = req->local_done_arg;
	struct nofuse_refresh_waiter *w, *n;
	int result = req->rp.result;
	bool reissue = false;
	LIST_HEAD(done);

	sd_mutex_lock(&ns->inode_lock);
	if (result == SD_RES_SUCCESS &&
	    oid_to_vid(req->rq.obj.oid) != ns->vid)
		/* issued before replace_namespace_vdi(), already current */
		sd_debug("dropping the refresh of replaced VDI %"PRIx32,
			 oid_to_vid(req->rq.obj.oid));
	else if (result == SD_RES_SUCCESS)
		memcpy(ns->inode, req->data,
		       ns_inode_len((struct sd_inode *)req->data));
	else
		sd_err("VDI %"PRIx32" inode refresh failed: %s",
		       ns->vid, sd_strerror(result));
	list_splice_init(&ns->refresh_waiters, &done);
	if (!list_empty(&ns->refresh_next_waiters)) {
		/*
		 * These joined after the read above had been issued, so
		 * it might not reflect the invalidation they saw: give
		 * them a fresh read (refresh_pending stays set).
		 */
		list_splice_init(&ns->refresh_next_waiters,
				 &ns->refresh_waiters);
		reissue = true;
	} else
		ns->refresh_pending = false;
	sd_mutex_unlock(&ns->inode_lock);

	free(req->data);

	if (reissue)
		issue_refresh_read(ns);

	list_for_each_entry_safe(w, n, &done, node) {
		list_del(&w->node);
		w->done(w, result);
	}
	put_namespace(ns);
}

static void issue_refresh_read(struct nofuse_namespace *ns)
{
	size_t refresh_len = data_vid_offset(SD_INODE_DATA_INDEX);
	char *buf = xmalloc(refresh_len);

	/* Dropped by refresh_inode_done() */
	refcount_inc(&ns->refcnt);
	/*
	 * No SD_FLAG_CMD_TGT: this read must go through even while we're
	 * marked invalidated (that's the whole point), and
	 * is_inode_refresh_req() doesn't require the flag to run
	 * validate_myself() on success.
	 */
	sd_read_object_async(vid_to_vdi_oid(ns->vid), buf, refresh_len, 0,
			     refresh_inode_done, ns);
}

/*
 * Kicks off the asynchronous refresh read described above and, if 'w'
 * is non-NULL, calls w->done() once a refresh read issued *after* this
 * call has completed. Only one refresh read per namespace is in flight
 * at any time: callers arriving while one is pending are queued for
 * the next one, so a burst of SD_RES_INODE_INVALIDATED completions
 * costs at most two full inode reads rather than one per command.
 */
void refresh_inode_async_wait(struct nofuse_namespace *ns,
			      struct nofuse_refresh_waiter *w)
{
	sd_mutex_lock(&ns->inode_lock);
	if (ns->refresh_pending) {
		if (w)
			list_add_tail(&w->node, &ns->refresh_next_waiters);
		sd_mutex_unlock(&ns->inode_lock);
		return;
	}
	ns->refresh_pending = true;
	if (w)
		list_add_tail(&w->node, &ns->refresh_waiters);
	sd_mutex_unlock(&ns->inode_lock);

	issue_refresh_read(ns);
}

/*
 * Fire-and-forget variant: concurrent commands racing the same
 * invalidation all just fail with NVME_SC_CTRL_PATH_ERROR and let the
 * host retry, rather than waiting for the refresh.
 */
void refresh_inode_async(struct nofuse_namespace *ns)
{
	refresh_inode_async_wait(ns, NULL);
}

/* How long writes wait for replace_namespace_vdi(), in seconds */
#define NS_REPLACE_TIMEOUT 30

/*
 * The status for a command whose write to 'oid' of the VDI of 'ns' failed
 * with SD_RES_READONLY: the VDI has become a snapshot, and the new working
 * VDI is about to replace it, see replace_namespace_vdi().  Have the host
 * retry the command meanwhile, with a path error as for an invalidated
 * inode, unless the replacement doesn't come: then the namespace has
 * really become read-only.
 */
uint16_t ns_readonly_status(struct nofuse_namespace *ns, uint64_t oid)
{
	time_t now = time(NULL), since;

	/* replaced since the command was submitted */
	if (oid_to_vid(oid) != uatomic_read(&ns->vid))
		return NVME_SC_CTRL_PATH_ERROR;
	since = uatomic_cmpxchg(&ns->readonly_since, 0, now);
	if (!since) {
		sd_info("VDI %"PRIx32" of NSID %u has become read-only, "
			"waiting for its replacement", ns->vid, ns->nsid);
		/* in case this node missed the change of the ACL */
		nvmet_notify_member_change(ns->subsys_id);
		return NVME_SC_CTRL_PATH_ERROR;
	}
	if (now - since < NS_REPLACE_TIMEOUT)
		return NVME_SC_CTRL_PATH_ERROR;
	return NVME_SC_READ_ONLY | NVME_SC_DNR;
}

int lookup_vdi_name(const char *vdiname, uint32_t acl, uint32_t *vid)
{
	int ret;
	struct sd_req req;
	struct sd_rsp *rsp = (struct sd_rsp *)&req;
	char buf[SD_MAX_VDI_LEN];

	memset(buf, 0, sizeof(buf));
	pstrcpy(buf, SD_MAX_VDI_LEN, vdiname);

	sd_init_req(&req, SD_OP_GET_VDI_INFO);
	req.data_length = SD_MAX_VDI_LEN;
	req.flags = SD_FLAG_CMD_WRITE;
	req.vdi.acl = acl;

	ret = sheep_exec_req(&sys->this_node.nid, &req, buf);
	if (ret < 0)
		return SD_RES_NETWORK_ERROR;

	if (ret == SD_RES_SUCCESS)
		*vid = rsp->vdi.vdi_id;

	return ret;
}

/*
 * A namespace keeps the inode of its VDI for the data_vdi_id[] lookups of
 * its I/O. A struct sd_inode is 12MB, nearly all of it data_vdi_id[]
 * entries beyond the end of the VDI, and every sheep keeps one for each
 * namespace. Map it anonymously, so that only the pages written to take
 * memory, and read and copy only the part of it the VDI uses, see
 * ns_inode_len(). It can't be allocated to that size: the VDI can grow.
 */
static struct sd_inode *alloc_ns_inode(void)
{
	void *inode = mmap(NULL, SD_INODE_SIZE, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (inode == MAP_FAILED)
		panic("Out of memory");
	return inode;
}

static void free_ns_inode(struct sd_inode *inode)
{
	munmap(inode, SD_INODE_SIZE);
}

/*
 * The length of the part of 'inode' its VDI uses: the header and the
 * data_vdi_id[] entries, or the B-tree index, for its size. Needs the
 * header and, for a B-tree, its sd_index_header.
 */
size_t ns_inode_len(struct sd_inode *inode)
{
	uint64_t nr;

	if (sd_store_policy_is_hyper(&inode->header))
		return SD_INODE_HEADER_SIZE +
			sd_inode_get_meta_size(inode, SD_INODE_SIZE);
	/*
	 * The namespace I/O indexes data_vdi_id[] by SD_DATA_OBJ_SIZE, not
	 * by the object size of the VDI, so cover both.
	 */
	nr = MAX(count_data_objs(&inode->header),
		 DIV_ROUND_UP(inode->header.vdi_size, SD_DATA_OBJ_SIZE));
	return data_vid_offset(MIN(nr, SD_INODE_DATA_INDEX));
}

/* Read the part of the inode of VDI 'vid' it uses into 'inode' */
static int read_ns_inode(uint32_t vid, struct sd_inode *inode)
{
	uint64_t oid = vid_to_vdi_oid(vid);
	size_t hlen = SD_INODE_HEADER_SIZE + sizeof(struct sd_index_header);
	size_t len;
	int ret;

	ret = sd_read_object(oid, (char *)inode, hlen, 0);
	if (ret != SD_RES_SUCCESS)
		return ret;
	len = ns_inode_len(inode);
	if (len <= hlen)
		return SD_RES_SUCCESS;
	return sd_read_object(oid, (char *)inode + hlen, len - hlen, hlen);
}

/*
 * All namespaces, including the ones unregistered already but with commands
 * in flight still, see nvmet_resv_drain()
 */
static LIST_HEAD(resv_ns_list);
static struct sd_mutex resv_ns_lock = SD_MUTEX_INITIALIZER;

struct resv_load_work {
	struct work work;
	struct nofuse_namespace *ns;
	uint32_t vid;
};

static void resv_load_fn(struct work *work)
{
	struct resv_load_work *lw =
		container_of(work, struct resv_load_work, work);

	vdi_resv_load(lw->vid);
}

static void resv_load_done(struct work *work)
{
	struct resv_load_work *lw =
		container_of(work, struct resv_load_work, work);

	__atomic_store_n(&lw->ns->resv_loading, false, __ATOMIC_RELEASE);
	put_namespace(lw->ns);
	free(lw);
}

/*
 * The reservation of the VDI of 'ns' isn't loaded (see vdi_resv_load()),
 * which register_namespace() does, unless it failed, or the namespace has
 * switched to a new VDI since: load it in the background.
 */
void ns_resv_load(struct nofuse_namespace *ns)
{
	struct resv_load_work *lw;

	if (__atomic_exchange_n(&ns->resv_loading, true, __ATOMIC_ACQ_REL))
		return;
	lw = xzalloc(sizeof(*lw));
	refcount_inc(&ns->refcnt);
	lw->ns = ns;
	lw->vid = ns->vid;
	lw->work.fn = resv_load_fn;
	lw->work.done = resv_load_done;
	queue_work(sys->nvmet_resv_wqueue, &lw->work);
}

/*
 * Check the I/O command 'qe' of namespace qe->ns against the reservation
 * (see sheep/resv.c), and keep track of it until it completes, for
 * nvmet_resv_drain().  The check and the tracking have to be done under
 * resv_lock together: once nvmet_resv_drain() sees a change applied, a
 * command checked before it is on the list.  Returns an NVMe status.
 */
int ns_resv_admit(struct nofuse_queue *ep, struct ep_qe *qe, bool write)
{
	struct nofuse_namespace *ns = qe->ns;
	uint32_t seq;
	int ret;

	sd_mutex_lock(&ns->resv_lock);
	ret = vdi_resv_check(ns->vid, ep->ctrl->hostid, write, &seq);
	if (ret == SD_RES_SUCCESS) {
		qe->resv_vid = ns->vid;
		qe->resv_seq = seq;
		qe->resv_tracked = true;
		INIT_LIST_NODE(&qe->resv_node);
		list_add_tail(&qe->resv_node, &ns->resv_inflight);
	}
	sd_mutex_unlock(&ns->resv_lock);

	if (ret == SD_RES_AGAIN) {
		/* the host retries once the reservation is loaded */
		ns_resv_load(ns);
		return NVME_SC_NS_NOT_READY;
	}
	if (ret != SD_RES_SUCCESS) {
		ctrl_info(ep, "nsid %u tag %#x reservation conflict",
			  ns->nsid, qe->tag);
		return NVME_SC_RESERVATION_CONFLICT | NVME_SC_DNR;
	}
	return NVME_SC_SUCCESS;
}

/* Whether commands checked against the change 'seq' or a later one remain */
static bool resv_inflight_before(uint32_t vid, uint32_t seq)
{
	struct nofuse_namespace *ns;
	struct ep_qe *qe;
	bool found = false;

	sd_mutex_lock(&resv_ns_lock);
	list_for_each_entry(ns, &resv_ns_list, resv_ns_node) {
		sd_mutex_lock(&ns->resv_lock);
		list_for_each_entry(qe, &ns->resv_inflight, resv_node) {
			if (qe->resv_vid == vid &&
			    (int32_t)(qe->resv_seq - seq) < 0) {
				found = true;
				break;
			}
		}
		sd_mutex_unlock(&ns->resv_lock);
		if (found)
			break;
	}
	sd_mutex_unlock(&resv_ns_lock);
	return found;
}

/*
 * Wait for the I/O commands to VDI 'vid' which were checked against the
 * reservation before its change 'seq' to complete, see vdi_resv_drain()
 */
int nvmet_resv_drain(uint32_t vid, uint32_t seq, int timeout_ms)
{
	int ms;

	for (ms = 0; resv_inflight_before(vid, seq); ms += 10) {
		if (ms >= timeout_ms) {
			sd_err("commands to VDI %"PRIx32" before reservation "
			       "change %"PRIu32" are still in flight", vid,
			       seq);
			return SD_RES_AGAIN;
		}
		usleep(10000);
	}
	return SD_RES_SUCCESS;
}

/*
 * The Commands Quiesce Time of TP4129, in ms: how long after the host has lost
 * a controller its commands may still be processed.  A host waits for KATO and
 * then CQT before it retries them on another controller.
 *
 * Without a lease nothing bounds that.  With one, a node which has lost the
 * cluster -- and maybe the host with it -- refuses all I/O once its lease has
 * expired, which is at most its TTL after it last talked to the lease server
 * (see sys_lease_expired()).  A node which only lost the host terminates the
 * controller once it notices, and its commands quiesce well within that, see
 * disconnect_queue().
 */
uint16_t nvmet_cqt(void)
{
	uint64_t ms = (uint64_t)sys_lease_ttl() * 1000;

	return ms > UINT16_MAX ? UINT16_MAX : ms;
}

/*
 * When the NVM Subsystem Reset of a format started on this node (see
 * nvmet_subsys_reset_ctrls()), or 0: until nvmet_reset_subsystems() has
 * removed the subsystems, no host may connect, see nvmet_connect_status().
 */
static uint64_t subsys_reset_start;

/*
 * The status to fail a Connect with while the subsystems are reset, or 0.
 * Busy for RESET_DRAIN_TIMEOUT, ie while the format may still go on; if
 * it hasn't finished by then, it failed, or the node which started it went
 * away, and the subsystems are in an undefined state: fail every Connect
 * for good then, until the cluster is formatted again.
 */
uint16_t nvmet_connect_status(void)
{
	uint64_t start = uatomic_read(&subsys_reset_start);

	if (!start)
		return 0;
	if (clock_get_monotonic() - start <
	    RESET_DRAIN_TIMEOUT * 1000000000ULL)
		return NVME_SC_CONNECT_CTRL_BUSY;
	return NVME_SC_CONNECT_CTRL_BUSY | NVME_SC_DNR;
}

/* How long nvmet_reset_ctrls() waits for the controllers to go away */
#define RESET_CTRLS_TIMEOUT_MS 10000

static int nr_ctrls(void)
{
	struct nofuse_subsystem *subsys;
	struct nofuse_ctrl *ctrl;
	int nr = 0;

	sd_mutex_lock(&this_ctx->subsys_lock);
	rb_for_each_entry(subsys, &this_ctx->subsys_root, rb) {
		sd_mutex_lock(&subsys->cntlid_mutex);
		list_for_each_entry(ctrl, &subsys->ctrl_list, node)
			nr++;
		sd_mutex_unlock(&subsys->cntlid_mutex);
	}
	sd_mutex_unlock(&this_ctx->subsys_lock);
	return nr;
}

/*
 * A Controller Level Reset of every controller on this node, for SD_OP_RESET:
 * terminate their associations, and wait for them to go away.  The hosts see
 * their outstanding commands aborted and connect again, but only once the
 * reset is over (see handle_connect()).
 *
 * This runs once the node is drained, while new requests still fail with
 * SD_RES_RESET: so none of the commands the hosts retry on another path can
 * still be in flight here, which is what TP4129 expects of a controller reset.
 */
static int reset_ctrls(enum nofuse_ctrl_stop how)
{
	struct nofuse_subsystem *subsys;
	int nr, ms;

	if (!this_ctx)
		return SD_RES_SUCCESS;

	if (how == CTRL_STOP_SUBSYS_RESET)
		uatomic_set(&subsys_reset_start, clock_get_monotonic());

	sd_mutex_lock(&this_ctx->subsys_lock);
	rb_for_each_entry(subsys, &this_ctx->subsys_root, rb)
		disconnect_subsys_ctrls(subsys, how);
	sd_mutex_unlock(&this_ctx->subsys_lock);

	for (ms = 0; (nr = nr_ctrls()) > 0; ms += 10) {
		if (ms >= RESET_CTRLS_TIMEOUT_MS) {
			sd_err("%d controllers still connected after reset",
			       nr);
			return SD_RES_TIMEOUT;
		}
		usleep(10000);
	}
	sd_info("reset all controllers");
	return SD_RES_SUCCESS;
}

int nvmet_reset_ctrls(void)
{
	return reset_ctrls(CTRL_STOP_RESET);
}

/*
 * The same with an NVM Subsystem Reset, before the cluster is formatted
 * (SD_FLAG_CMD_SUBSYS_RESET, see cluster_make_fs_prepare()): so no command is
 * in flight anymore when the format removes the subsystems, see
 * nvmet_reset_subsystems().  No host may connect again until then.
 */
int nvmet_subsys_reset_ctrls(void)
{
	return reset_ctrls(CTRL_STOP_SUBSYS_RESET);
}

/*
 * The node shuts down: stop_port() is about to cancel the queues of every
 * controller, which then go away as if their association was lost. Report
 * a completed shutdown instead, and fail the commands still arriving until
 * then with a path error, for the hosts to retry them on another node.
 */
void nvmet_shutdown_ctrls(void)
{
	struct nofuse_subsystem *subsys;
	struct nofuse_ctrl *ctrl;

	if (!this_ctx)
		return;
	sd_mutex_lock(&this_ctx->subsys_lock);
	rb_for_each_entry(subsys, &this_ctx->subsys_root, rb) {
		sd_mutex_lock(&subsys->cntlid_mutex);
		list_for_each_entry(ctrl, &subsys->ctrl_list, node)
			ctrl_stop(ctrl, CTRL_STOP_SHUTDOWN);
		sd_mutex_unlock(&subsys->cntlid_mutex);
	}
	sd_mutex_unlock(&this_ctx->subsys_lock);
}

static void free_namespace(struct nofuse_namespace *ns)
{
	/*
	 * Waiters only exist while a refresh read is in flight, and that
	 * read holds a reference until it has completed all of them.
	 */
	sd_assert(list_empty(&ns->refresh_waiters));
	sd_assert(list_empty(&ns->refresh_next_waiters));
	/* each command in flight holds a reference */
	sd_assert(list_empty(&ns->resv_inflight));
	sd_mutex_lock(&resv_ns_lock);
	list_del(&ns->resv_ns_node);
	sd_mutex_unlock(&resv_ns_lock);
	sd_destroy_mutex(&ns->resv_lock);
	put_subsystem(ns->subsys);
	free_ns_inode(ns->inode);
	sd_destroy_mutex(&ns->inode_lock);
	free(ns);
}

void put_namespace(struct nofuse_namespace *ns)
{
	if (refcount_dec(&ns->refcnt))
		return;
	sd_debug("free namespace %u (VDI %06x)", ns->nsid, ns->vid);
	free_namespace(ns);
}

/*
 * Look up namespace 'nsid' for an I/O command, and account the command in
 * sys->nr_nvmet_cmds until qe_put_ns(): SD_OP_RESET waits for these, too.
 */
struct nofuse_namespace *qe_get_ns(struct nofuse_queue *ep, struct ep_qe *qe,
				   uint32_t nsid)
{
	qe->ns = lookup_namespace(ep->ctrl, nsid);
	if (qe->ns)
		uatomic_inc(&sys->nr_nvmet_cmds);
	return qe->ns;
}

/* Drop the namespace reference of a command, when its tag is released */
void qe_put_ns(struct ep_qe *qe)
{
	if (!qe->ns)
		return;
	if (qe->resv_tracked) {
		sd_mutex_lock(&qe->ns->resv_lock);
		list_del(&qe->resv_node);
		sd_mutex_unlock(&qe->ns->resv_lock);
		qe->resv_tracked = false;
	}
	put_namespace(qe->ns);
	qe->ns = NULL;
	uatomic_dec(&sys->nr_nvmet_cmds);
	if (unlikely(uatomic_read(&sys->nr_drain_waiters) > 0))
		wakeup_drain_waiters();
}

/*
 * The NSID of VDI 'vid': its slot in the data_vdi_id[] of the ACL plus
 * one, which 'dog acl add vdi -n nsid' sets.  It is not the VDI id: a VDI
 * deleted and created again gets a new VDI id, and NVMe hosts reject a
 * new NSID with the UUID of the old namespace as a duplicate, failing the
 * I/O to the old NSID.  dog fills in the slot and max_data_id_nr before
 * setting the ACL of the VDI, which registers the namespace.  Returns 0
 * if the VDI isn't in the ACL.
 */
static uint32_t acl_slot_nsid(struct nofuse_subsystem *subsys, uint32_t vid)
{
	struct sd_inode_header *hdr;
	uint32_t *slots, nr, nsid = 0;
	int ret;

	hdr = xmalloc(SD_INODE_HEADER_SIZE);
	ret = sd_read_object(vid_to_vdi_oid(subsys->id), (char *)hdr,
			     SD_INODE_HEADER_SIZE, 0);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to read ACL %"PRIx32": %s", subsys->id,
		       sd_strerror(ret));
		free(hdr);
		return 0;
	}
	nr = MIN(hdr->max_data_id_nr, SD_INODE_DATA_INDEX);
	free(hdr);
	if (!nr)
		return 0;

	slots = xmalloc(nr * sizeof(*slots));
	ret = sd_read_object(vid_to_vdi_oid(subsys->id), (char *)slots,
			     nr * sizeof(*slots), data_vid_offset(0));
	if (ret != SD_RES_SUCCESS)
		sd_err("failed to read VDIs of ACL %"PRIx32": %s",
		       subsys->id, sd_strerror(ret));
	else {
		for (uint32_t i = 0; i < nr; i++) {
			if (slots[i] == vid) {
				nsid = i + 1;
				break;
			}
		}
	}
	free(slots);
	return nsid;
}

/*
 * Register VDI 'vid' of the ACL of 'subsys' as a namespace. Returns
 * -EAGAIN if it should be tried again on the next node change.
 */
static int register_namespace(struct nofuse_subsystem *subsys, uint32_t vid)
{
	struct nofuse_namespace *ns, *new = NULL;
	struct vnode_info *vinfo;
	const struct sd_vnode *vnode;
	struct sd_inode *inode;
	uint64_t oid;
	uint32_t nsid, ana_grpid;
	int ret = 0;

	inode = alloc_ns_inode();
	ret = read_ns_inode(vid, inode);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to read inode of VDI %"PRIx32": %s", vid,
		       sd_strerror(ret));
		free_ns_inode(inode);
		return -EAGAIN;
	}

	nsid = acl_slot_nsid(subsys, vid);
	if (!nsid) {
		sd_err("VDI %"PRIx32" ('%s') not listed in ACL %"PRIx32,
		       vid, inode->header.name, subsys->id);
		free_ns_inode(inode);
		return -ENOENT;
	}
	if (nsid > MAX_NSID) {
		sd_err("VDI %"PRIx32" ('%s') has NSID %u, the maximum is %u",
		       vid, inode->header.name, nsid, MAX_NSID);
		free_ns_inode(inode);
		return -ERANGE;
	}

	/*
	 * The ANA group is the zone of the VDI object's first vnode. Before
	 * this node has seen the cluster membership -- nofuse can start
	 * before a restarted sheep has completed joining -- there are no
	 * vnodes yet: have register_subsystems() try again on the next node
	 * change.
	 */
	oid = vid_to_vdi_oid(vid);
	vinfo = get_vnode_info();
	vnode = vinfo ? oid_to_first_vnode(oid, &vinfo->vroot) : NULL;
	ana_grpid = vnode ? vnode->node->zone + 1 : 0;
	put_vnode_info(vinfo);
	if (!vnode) {
		sd_info("VDI %"PRIx32" ('%s'): no cluster nodes yet, "
			"deferring registration", vid, inode->header.name);
		free_ns_inode(inode);
		return -EAGAIN;
	}

	/*
	 * Before the target checks I/O against the reservation, which may be
	 * one from before all nodes stopped, see sheep/resv.c
	 */
	ret = vdi_resv_load(vid);
	if (ret != SD_RES_SUCCESS) {
		sd_info("VDI %"PRIx32" ('%s'): failed to load the reservation, "
			"deferring registration", vid, inode->header.name);
		free_ns_inode(inode);
		return -EAGAIN;
	}

	sd_debug("register VDI %06x ('%s') as namespace %u",
		 vid, inode->header.name, nsid);

	ns = xzalloc(sizeof(*ns));
	refcount_inc(&subsys->refcnt);
	ns->subsys = subsys;
	ns->subsys_id = subsys->id;
	ns->nsid = nsid;
	ns->vid = vid;
	ns->size = inode->header.vdi_size;
	ns->blksize = 1U << ns_lba_shift(&inode->header);
	ns->readonly = false;
	ns->enabled = true;
	ns->registered = false;
	ns->ana_grpid = ana_grpid;
	memcpy(ns->uuid, inode->header.uuid, sizeof(ns->uuid));
	ns->inode = inode;
	refcount_set(&ns->refcnt, 1);
	sd_init_mutex(&ns->inode_lock);
	INIT_LIST_HEAD(&ns->refresh_waiters);
	INIT_LIST_HEAD(&ns->refresh_next_waiters);
	sd_init_mutex(&ns->resv_lock);
	INIT_LIST_HEAD(&ns->resv_inflight);
	sd_mutex_lock(&resv_ns_lock);
	list_add_tail(&ns->resv_ns_node, &resv_ns_list);
	sd_mutex_unlock(&resv_ns_lock);
#ifdef HAVE_IO_URING
	ns->ops = uring_register_ops();
#else
	ns->ops = vdi_register_ops();
#endif

	sd_mutex_lock(&this_ctx->ns_lock);
	new = rb_insert(&this_ctx->ns_root, ns, rb, ns_cmp);
	if (new) {
		if (new->vid != ns->vid ||
		    memcmp(new->uuid, ns->uuid, sizeof(ns->uuid))) {
			/* Namespace has changed */
			sd_warn("Namespace %u has changed", nsid);
			ret = -EBUSY;
		} else {
			/*
			 * Can happen during start up: register_subsystems()'s
			 * one-time local scan can run before this sheep has
			 * seen the full cluster membership, computing
			 * ana_grpid from an incomplete vnode ring. A later
			 * re-registration (via the ACL_CHANGE event, once
			 * membership has converged) must still take effect,
			 * or nodes can permanently disagree on which ANA
			 * group is optimized for this namespace.
			 */
			sd_debug("Namespace %u already present", nsid);
			new->ana_grpid = ns->ana_grpid;
			new->size = ns->size;
			new->blksize = ns->blksize;
			put_namespace(ns);
			ns = NULL;
		}
	}
	sd_mutex_unlock(&this_ctx->ns_lock);

	if (ret < 0) {
		raise_ns_changed_aen(subsys, ns->nsid);
		put_namespace(ns);
	} else if (ns) {
		ret = register_vdi(ns, false);
		if (ret < 0) {
			sd_mutex_lock(&this_ctx->ns_lock);
			rb_erase(&ns->rb, &this_ctx->ns_root);
			sd_mutex_unlock(&this_ctx->ns_lock);
			put_namespace(ns);
		} else {
			/*
			 * Only the first node locking the VDI starts out
			 * as its owner; every node joining later starts
			 * out invalidated (add_participant() in
			 * sheep/vdi.c), so the first write would fail
			 * with SD_RES_INODE_INVALIDATED. That's a path
			 * error under all_nodes_optimized, which the host
			 * doesn't retry for passthrough commands. Refresh
			 * the inode now instead, which also picks up any
			 * change since the read above.
			 */
			if (is_refresh_required(ns->vid)) {
				int rc = refresh_inode_sync(ns);

				if (rc != SD_RES_SUCCESS)
					sd_warn("VDI %"PRIx32": inode refresh "
						"failed: %s", ns->vid,
						sd_strerror(rc));
			}
			ns->registered = true;
			raise_ns_changed_aen(subsys, ns->nsid);
		}
	}
	return ret;
}

/*
 * Unregister the namespace of VDI 'vid', and unregister this node from the
 * VDI if 'unlock' -- not after the cluster was formatted, which dropped the
 * state of all VDIs.
 */
static int unregister_namespace(uint32_t subsys_id, uint32_t vid, bool unlock)
{
	struct nofuse_namespace *ns, *found = NULL;
	int ret = 0;

	sd_debug("unregister VDI %06x", vid);
	sd_mutex_lock(&this_ctx->ns_lock);
	rb_for_each_entry(ns, &this_ctx->ns_root, rb) {
		if (ns->subsys_id == subsys_id && ns->vid == vid) {
			found = ns;
			break;
		}
	}
	if (found)
		rb_erase(&found->rb, &this_ctx->ns_root);
	sd_mutex_unlock(&this_ctx->ns_lock);
	ns = found;
	if (!ns) {
		sd_warn("namespace of VDI '%06x' not found", vid);
		return -ENODEV;
	}
	if (unlock)
		ret = register_vdi(ns, true);
	if (ret < 0)
		sd_warn("Failed to unregister namespace %u", ns->nsid);

	ns->registered = false;
	raise_ns_changed_aen(ns->subsys, ns->nsid);
	put_namespace(ns);
	return ret;
}

/*
 * Fill in the ANA group descriptors for 'subsys_id' as seen from 'portid',
 * walking the live namespace list. A port always reports itself as optimized
 * for the ANA group matching its own portid (ports and ANA groups share the
 * same id space, see nofuse_main()) and non-optimized for every other
 * group a namespace happens to be in. If 'optimized' is set all portids
 * report as optimized.
 * We don't really change the ANA configuration on the fly, so chgcnt
 * is always 0.
 */
int ana_log_entries(uint32_t subsys_id, unsigned int portid,
		    uint8_t *log, int log_len)
{
	struct nvme_ana_rsp_hdr *hdr = (struct nvme_ana_rsp_hdr *)log;
	uint8_t *grp_ptr = (uint8_t *)hdr->entries;
	struct nofuse_namespace *ns;
	int ngrps = 0, nr_zones = cluster_nr_zones();

	sd_mutex_lock(&this_ctx->ns_lock);
	for (int grpid = 1; grpid <= nr_zones; grpid++) {
		struct nvme_ana_group_desc *desc =
			(struct nvme_ana_group_desc *)grp_ptr;
		size_t avail = log_len - (grp_ptr - log);
		uint32_t nnsids = 0;

		if (avail < sizeof(*desc))
			break;
		avail -= sizeof(*desc);

		rb_for_each_entry(ns, &this_ctx->ns_root, rb) {
			if (ns->subsys_id != subsys_id ||
			    ns->ana_grpid != (uint32_t)grpid)
				continue;
			if (avail < sizeof(desc->nsids[0]))
				break;
			desc->nsids[nnsids++] = htole32(ns->nsid);
			avail -= sizeof(desc->nsids[0]);
		}

		desc->grpid = htole32(grpid);
		desc->nnsids = htole32(nnsids);
		desc->chgcnt = htole64(0);
		if (sys->all_nodes_optimized)
			desc->state = NVME_ANA_OPTIMIZED;
		else
			desc->state = ((uint32_t)grpid == portid) ?
				NVME_ANA_OPTIMIZED : NVME_ANA_NONOPTIMIZED;
		memset(desc->rsvd17, 0, sizeof(desc->rsvd17));
		sd_debug("grpid %u %u nsids state %d",
			 grpid, nnsids, desc->state);

		grp_ptr = (uint8_t *)&desc->nsids[nnsids];
		ngrps++;
	}
	sd_mutex_unlock(&this_ctx->ns_lock);

	hdr->ngrps = htole16(ngrps);
	return grp_ptr - log;
}

/*
 * Fill 'id' with the NSIDs of 'subsys' greater than 'start_nsid', in
 * ascending order (the order of ns_root), for the Active Namespace ID list
 * if 'active' is set, or the Allocated one otherwise.  A namespace only
 * becomes active once it is registered: until then, the identify commands
 * fail with Namespace Not Ready, and the host gets a Namespace Attribute
 * Changed event once registration succeeds (see register_namespace()).
 */
int identify_active_ns(struct nofuse_subsystem *subsys, uint32_t start_nsid,
		       char *id, size_t len, bool active)
{
	uint32_t *nsid = (uint32_t *)id;
	struct nofuse_namespace *ns;
	size_t id_len = 0;

	sd_mutex_lock(&this_ctx->ns_lock);
	rb_for_each_entry(ns, &this_ctx->ns_root, rb) {
		uint32_t n = htole32(ns->nsid);
		if (ns->subsys_id != subsys->id)
			continue;
		/* the list holds the NSIDs greater than start_nsid */
		if (ns->nsid <= start_nsid)
			continue;
		if (id_len + sizeof(*nsid) > len)
			break;
		if (active && (!ns->enabled || !ns->registered))
			continue;
		memcpy(nsid, &n, sizeof(uint32_t));
		nsid++;
		id_len += sizeof(*nsid);
	}
	sd_mutex_unlock(&this_ctx->ns_lock);
	sd_debug("subsys %s %lu active namespaces",
		 subsys->nqn, (unsigned long)id_len / sizeof(uint32_t));
	return id_len;
}

/*
 * Count the hosts in the ACL metadata 'inode', and set *found if
 * 'hostnqn' is one of them.  Count all hosts, not only 'hostnqn': no
 * hosts means any host is allowed.  An ACL with SD_VDI_FLAG_DENY set
 * allows no host at all, so it counts as one host which nobody is.
 */
static int count_allowed_hosts(const struct sd_inode_header *inode,
			       const char *hostnqn, bool *found)
{
	int num_allowed_hosts = 0;

	if (!inode)
		return 0;
	if (acl_denies_all(inode))
		return 1;
	for (int i = 0; i < sizeof(inode->metadata); i += SD_MAX_VDI_LEN) {
		const char *h = (const char *)&inode->metadata[i];

		if (!strlen(h))
			continue;
		if (hostnqn && !strcmp(hostnqn, h) && found)
			*found = true;
		num_allowed_hosts++;
	}
	return num_allowed_hosts;
}

static int __check_allowed_hosts(struct nofuse_subsystem *subsys,
				 const char *hostnqn, bool *found)
{
	return count_allowed_hosts(subsys->inode, hostnqn, found);
}

int nofuse_check_allowed_hosts(struct nofuse_subsystem *subsys,
			       const char *hostnqn, bool *found)
{
	int num_allowed_hosts = 0;

	sd_mutex_lock(&subsys->inode_lock);
	num_allowed_hosts = __check_allowed_hosts(subsys, hostnqn, found);
	sd_mutex_unlock(&subsys->inode_lock);
	return num_allowed_hosts;
}

/*
 * Look up the VDI 'dog nvme' stores the keys of 'hostnqn' in.  It shares
 * the name space with all other VDIs, and the data_vdi_id[] of anything
 * but a member VDI must not be taken for key records: treat a VDI of
 * that name which isn't one like no host VDI at all.  Only the flags are
 * read, the keys are read as needed.
 */
static int lookup_host_vdi(const char *hostnqn, uint32_t *vid)
{
	uint32_t vdi_flags;
	int ret;

	ret = lookup_vdi_name(hostnqn, 0, vid);
	if (ret != SD_RES_SUCCESS)
		return ret;
	ret = sd_read_object(vid_to_vdi_oid(*vid), (char *)&vdi_flags,
			     sizeof(vdi_flags),
			     offsetof(struct sd_inode_header, vdi_flags));
	if (ret != SD_RES_SUCCESS)
		return ret;
	if (!(vdi_flags & SD_VDI_FLAG_MEMBER)) {
		sd_warn("VDI %"PRIx32" named %s is no host VDI, ignoring it",
			*vid, hostnqn);
		return SD_RES_NO_VDI;
	}
	return SD_RES_SUCCESS;
}

/*
 * Read the keys 'dog nvme' stored in the VDI of 'hostnqn' whose protocol
 * starts with 'prefix', skipping the expired and revoked ones, into a new
 * array *keys, which the caller frees.  Return their number, or -EIO.
 * Without a host VDI there are no keys.  The entries are packed at the
 * start of data_vdi_id[], so read them in chunks until the first empty
 * one.
 */
static int read_host_keys(const char *hostnqn, const char *prefix,
			  struct nvme_psk_data **keys)
{
	const unsigned int chunk = 32;
	const unsigned int num_entries = SD_INODE_DATA_INDEX_SIZE /
		sizeof(struct nvme_psk_data);
	struct nvme_psk_data *psk;
	unsigned int nr = 0;
	uint32_t vid;
	int ret;

	*keys = NULL;
	ret = lookup_host_vdi(hostnqn, &vid);
	if (ret == SD_RES_NO_VDI)
		return 0;
	if (ret != SD_RES_SUCCESS) {
		sd_warn("failed to look up host %s: %s", hostnqn,
			sd_strerror(ret));
		return -EIO;
	}

	psk = xmalloc(chunk * sizeof(*psk));
	for (unsigned int i = 0; i < num_entries; i += chunk) {
		unsigned int n = MIN(chunk, num_entries - i), j;

		ret = sd_read_object(vid_to_vdi_oid(vid), (char *)psk,
				     n * sizeof(*psk),
				     data_vid_offset(0) + i * sizeof(*psk));
		if (ret != SD_RES_SUCCESS) {
			sd_warn("failed to read keys of host %s: %s",
				hostnqn, sd_strerror(ret));
			free(psk);
			free(*keys);
			*keys = NULL;
			return -EIO;
		}
		for (j = 0; j < n && psk[j].protocol[0]; j++) {
			if (strncmp(psk[j].protocol, prefix, strlen(prefix)) ||
			    (psk[j].flags & (NVME_PSK_FLAG_EXPIRED |
					     NVME_PSK_FLAG_REVOKED)))
				continue;
			*keys = xrealloc(*keys, (nr + 1) * sizeof(**keys));
			(*keys)[nr++] = psk[j];
		}
		if (j < n)
			break;
	}
	free(psk);
	return nr;
}

/* The TLS PSKs 'dog nvme psk import' stored, whose protocol is NVMe1Rhh */
#define TLS_PSK_PREFIX "NVMe"

static bool tls_psk_matches(const struct nvme_psk_data *p,
			    const char *protocol, const char *subsysnqn,
			    const char *digest)
{
	/* a SHA-384 digest fills digest[] without a terminating NUL */
	return !strncmp(p->protocol, protocol, sizeof(p->protocol)) &&
		!strncmp(p->subsysnqn, subsysnqn, sizeof(p->subsysnqn)) &&
		(!digest || (p->digest_len == strlen(digest) &&
			     p->digest_len <= sizeof(p->digest) &&
			     !memcmp(p->digest, digest, p->digest_len)));
}

/*
 * 'tls' is set if the host has a TLS PSK for the subsystem; an NVMe/TCP
 * port detects TLS connections, so it announces them as not required.
 */
static void format_disc_entry(struct nvmf_disc_rsp_page_entry *entry,
		const struct node_id *nid, uint16_t portid,
		struct nofuse_subsystem *subsys, bool tls)
{
	const char *tsas = NULL;

	if (!entry)
		return;
	memset(entry, 0, sizeof(*entry));
	entry->cntlid = (uint16_t)NVME_CNTLID_DYNAMIC;
	entry->asqsz = htole16(NVMF_AQ_DEPTH);
	entry->subtype = subsys->type;
	entry->portid = htole16(portid);
	subsys_nqn(subsys, entry->subnqn, sizeof(entry->subnqn));
	pstrcpy(entry->traddr, sizeof(entry->traddr),
		addr_to_str(nid->io_addr, 0));
	snprintf(entry->trsvcid, sizeof(entry->trsvcid), "%u", nid->io_port);

	entry->trtype = nid_to_nvme_transport(nid, &tsas);
	entry->adrfam = strchr(entry->traddr, ':') ?
		NVMF_ADDR_FAMILY_IP6 : NVMF_ADDR_FAMILY_IP4;

	entry->treq = NVMF_TREQ_NOT_SPECIFIED;
	entry->tsas.tcp.sectype = NVMF_TCP_SECTYPE_NONE;
	if ((tsas && !strcmp(tsas, "tls1.3")) ||
	    (tls && entry->trtype == NVMF_TRTYPE_TCP)) {
		entry->tsas.tcp.sectype = NVMF_TCP_SECTYPE_TLS13;
		entry->treq = NVMF_TREQ_NOT_REQUIRED;
	}

	if (entry->trtype == NVMF_TRTYPE_LOOP)
		entry->adrfam = NVMF_ADDR_FAMILY_LOOP;
	if (entry->trtype == NVMF_TRTYPE_FC)
		entry->adrfam = NVMF_ADDR_FAMILY_FC;
	if (entry->trtype == NVMF_TRTYPE_RDMA) {
		entry->adrfam = NVMF_ADDR_FAMILY_IP4;
		entry->treq = NVMF_TREQ_REQUIRED;
		entry->tsas.rdma.qptype = NVMF_RDMA_QPTYPE_CONNECTED;
		entry->tsas.rdma.prtype = NVMF_RDMA_PRTYPE_NOT_SPECIFIED;
		entry->tsas.rdma.cms = NVMF_RDMA_CMS_RDMA_CM;
		entry->tsas.rdma.pkey = 0;
		if (tsas) {
			if (!strcmp(tsas, "roce"))
				entry->tsas.rdma.prtype =
					NVMF_RDMA_PRTYPE_ROCE;
			else if (!strcmp(tsas, "rocev2"))
				entry->tsas.rdma.prtype =
					NVMF_RDMA_PRTYPE_ROCEV2;
			else if (!strcmp(tsas, "iwarp"))
				entry->tsas.rdma.prtype =
					NVMF_RDMA_PRTYPE_IWARP;
			else if (!strcmp(tsas, "ib"))
				entry->tsas.rdma.prtype =
					NVMF_RDMA_PRTYPE_IB;
		}
	}
	if (entry->trtype == NVMF_TRTYPE_TCP &&
	    (entry->adrfam != NVMF_ADDR_FAMILY_IP4 &&
	     entry->adrfam != NVMF_ADDR_FAMILY_IP6)) {
		if (strchr(entry->traddr, ':'))
			entry->adrfam = NVMF_ADDR_FAMILY_IP6;
		else
			entry->adrfam = NVMF_ADDR_FAMILY_IP4;
	}
}

static size_t format_port_disc_log(const struct node_id *nid, uint16_t portid,
		const char *hostnqn, const struct nvme_psk_data *psks,
		int nr_psks, uint8_t *log, size_t log_len)
{
	struct nofuse_subsystem *subsys;
	size_t cur = 0;

	sd_mutex_lock(&this_ctx->subsys_lock);
	rb_for_each_entry(subsys, &this_ctx->subsys_root, rb) {
		int n;
		bool found = false;

		n = nofuse_check_allowed_hosts(subsys, hostnqn, &found);
		if (!found && n) {
			sd_debug("host %s not in subsys %s acl list",
				 hostnqn, subsys->nqn);
			continue;
		}
		if (log && cur < log_len) {
			struct nvmf_disc_rsp_page_entry *entry =
				(struct nvmf_disc_rsp_page_entry *)
				(log + cur);
			char dnqn[NVMF_NQN_FIELD_LEN];
			bool tls = false;

			if (subsys->type == NVME_NQN_CUR)
				disc_nqn(dnqn, sizeof(dnqn));
			for (int i = 0; i < nr_psks && !tls; i++) {
				tls = tls_psk_matches(&psks[i], psks[i].protocol,
						      subsys->nqn, NULL);
				/* or for the unique discovery NQN */
				if (!tls && subsys->type == NVME_NQN_CUR)
					tls = tls_psk_matches(&psks[i],
						psks[i].protocol, dnqn, NULL);
			}
			format_disc_entry(entry, nid, portid, subsys, tls);
		}
		cur += sizeof(struct nvmf_disc_rsp_page_entry);
	}
	sd_mutex_unlock(&this_ctx->subsys_lock);
	return cur;
}

/*
 * Discovery log entries for 'hostnqn': traverse every port
 * and call 'format_port_disc_log' on each, with the TLS PSKs of the host.
 *
 * Call this twice, like any log-entries helper: once with log == NULL to
 * get the required length, once with a real buffer of that length.
 */
size_t format_host_disc_log(const char *hostnqn,
			    uint8_t *log, size_t log_len)
{
	struct vnode_info *vinfo = get_vnode_info();
	struct nvme_psk_data *psks = NULL;
	struct sd_node *node;
	size_t cur = 0;
	int nr_psks = 0;

	if (!vinfo)
		return 0;
	/* only the flags of the entries need them */
	if (log)
		nr_psks = read_host_keys(hostnqn, TLS_PSK_PREFIX, &psks);
	if (nr_psks < 0)
		nr_psks = 0;
	rb_for_each_entry(node, &vinfo->nroot, rb) {
		const struct node_id *nid = &node->nid;

		if (!nid->io_port)
			continue;
		cur += format_port_disc_log(nid, node->zone + 1, hostnqn,
					    psks, nr_psks,
					    log ? log + cur : NULL,
					    log ? log_len - cur : 0);
	}
	put_vnode_info(vinfo);
	free(psks);
	return cur;
}

/*
 * Check whether 'hostnqn' may connect to 'subsys'. *has_host_vdi is set if
 * the host has a host VDI.  That alone doesn't mean it may authenticate:
 * the VDI also holds the retained TLS PSKs of the host.
 */
int check_allowed_hosts(struct nofuse_subsystem *subsys, const char *hostnqn,
			bool *has_host_vdi)
{
	bool allowed = false;
	int num_allowed_hosts = 0, ret;

	*has_host_vdi = false;
	num_allowed_hosts = nofuse_check_allowed_hosts(subsys, hostnqn,
						       &allowed);
	if (allowed) {
		uint32_t vid;

		ret = lookup_host_vdi(hostnqn, &vid);
		if (ret == SD_RES_NO_VDI) {
			/* no host VDI if authentication is not configured */
			ret = SD_RES_SUCCESS;
		} else if (ret == SD_RES_SUCCESS)
			*has_host_vdi = true;
		else
			sd_warn("failed to look up host %s: %s", hostnqn,
				sd_strerror(ret));
	} else
		ret = SD_RES_NO_VDI;
	if (!num_allowed_hosts)
		ret = SD_RES_SUCCESS;
	return ret;
}

static void copy_dhchap_key(struct nofuse_dhchap_key *key,
			    const struct nvme_psk_data *psk)
{
	if (sscanf(psk->protocol, "DHHC-1:%02hhx", &key->hash) != 1 ||
	    psk->key_len > sizeof(key->key))
		return;
	memcpy(key->key, psk->key, psk->key_len);
	key->len = psk->key_len;
}

/*
 * Read the DH-HMAC-CHAP keys of 'hostnqn' for 'subsysnqn' from the VDI
 * of the host into 'auth': the key of the host, stored with the host and
 * the subsystem NQN, which also holds the hash and the DH group to
 * select, and the key of the controller, stored with the NQNs swapped.
 * The first usable key of each wins.
 */
int read_dhchap_keys(const char *hostnqn, const char *subsysnqn,
		     struct nofuse_queue_auth *auth)
{
	struct nvme_psk_data *psk;
	bool host_found = false, ctrl_found = false;
	int n;

	memset(&auth->host_key, 0, sizeof(auth->host_key));
	memset(&auth->ctrl_key, 0, sizeof(auth->ctrl_key));
	auth->hash = 0;
	auth->dhgroup = -1;

	n = read_host_keys(hostnqn, "DHHC-", &psk);
	if (n < 0)
		return n;
	for (int i = 0; i < n && !(host_found && ctrl_found); i++) {
		const struct nvme_psk_data *p = &psk[i];

		if (!host_found && !strcmp(p->hostnqn, hostnqn) &&
		    !strcmp(p->subsysnqn, subsysnqn)) {
			host_found = true;
			copy_dhchap_key(&auth->host_key, p);
			auth->hash = p->dhchap_hash;
			if (p->flags & NVME_PSK_FLAG_DHGROUP)
				auth->dhgroup = p->dhchap_dhgroup;
		} else if (!ctrl_found && !strcmp(p->hostnqn, subsysnqn) &&
			   !strcmp(p->subsysnqn, hostnqn)) {
			ctrl_found = true;
			copy_dhchap_key(&auth->ctrl_key, p);
		}
	}
	free(psk);
	return 0;
}

/*
 * Copy the TLS PSK with 'identity', "NVMe1Rhh <hostnqn> <subsysnqn>
 * <digest>", from the ones 'dog nvme psk import' stored in the VDI of the
 * host, to 'key', which holds 'key_size' bytes.  Those are the derived TLS
 * PSKs, like the ones nvme-cli inserts into the '.nvme' keyring.  Return
 * the length of the key, 0 if there is none, or -EIO.
 */
static int read_tls_psk(const char *identity, uint8_t *key,
			size_t key_size)
{
	char protocol[16], hostnqn[256], subsysnqn[256], digest[129];
	struct nvme_psk_data *psk;
	int n, ret = 0;

	if (sscanf(identity, "%15s %255s %255s %128s",
		   protocol, hostnqn, subsysnqn, digest) != 4)
		return 0;
	n = read_host_keys(hostnqn, TLS_PSK_PREFIX, &psk);
	if (n < 0)
		return n;
	for (int i = 0; i < n; i++) {
		if (tls_psk_matches(&psk[i], protocol, subsysnqn, digest) &&
		    psk[i].key_len <= key_size) {
			memcpy(key, psk[i].key, psk[i].key_len);
			ret = psk[i].key_len;
			break;
		}
	}
	free(psk);
	return ret;
}

/*
 * The TLS PSKs secure channel concatenation generated, which the host
 * uses right away to connect the queues of the controller with TLS: one
 * per host and subsystem, the latest, as a reset of the controller
 * generates a new one.  The kernel target keeps them in its keyring.
 */
struct generated_tls_psk {
	struct list_node node;
	char hostnqn[NVMF_NQN_FIELD_LEN];
	char subsysnqn[NVMF_NQN_FIELD_LEN];
	char *identity;
	uint8_t key[64];
	size_t key_len;
};

static LIST_HEAD(generated_tls_psks);
static struct sd_mutex generated_tls_psk_lock = SD_MUTEX_INITIALIZER;

void add_generated_tls_psk(const char *identity, const char *hostnqn,
			   const char *subsysnqn, const uint8_t *key,
			   size_t key_len)
{
	struct generated_tls_psk *psk, *tmp;

	if (key_len > sizeof(psk->key))
		return;
	sd_mutex_lock(&generated_tls_psk_lock);
	list_for_each_entry_safe(psk, tmp, &generated_tls_psks, node) {
		if (!strcmp(psk->hostnqn, hostnqn) &&
		    !strcmp(psk->subsysnqn, subsysnqn)) {
			list_del(&psk->node);
			free(psk->identity);
			free(psk);
		}
	}
	psk = xzalloc(sizeof(*psk));
	pstrcpy(psk->hostnqn, sizeof(psk->hostnqn), hostnqn);
	pstrcpy(psk->subsysnqn, sizeof(psk->subsysnqn), subsysnqn);
	psk->identity = xstrdup(identity);
	memcpy(psk->key, key, key_len);
	psk->key_len = key_len;
	list_add_tail(&psk->node, &generated_tls_psks);
	sd_mutex_unlock(&generated_tls_psk_lock);
}

static int read_generated_tls_psk(const char *identity, void **key)
{
	struct generated_tls_psk *psk;
	int len = 0;

	sd_mutex_lock(&generated_tls_psk_lock);
	list_for_each_entry(psk, &generated_tls_psks, node) {
		if (!strcmp(psk->identity, identity)) {
			*key = xmalloc(psk->key_len);
			memcpy(*key, psk->key, psk->key_len);
			len = psk->key_len;
			break;
		}
	}
	sd_mutex_unlock(&generated_tls_psk_lock);
	return len;
}

/*
 * Look up the TLS PSK with 'identity' for a TLS handshake: first among the
 * generated ones, then the ones 'dog nvme psk import' stored, then in the
 * '.nvme' keyring.  Set
 * *key to a copy, which the caller frees, and return its length, or return
 * 0 if there is none.
 */
int get_tls_psk(const char *identity, void **key)
{
	uint8_t buf[sizeof(((struct nvme_psk_data *)NULL)->key)];
	int len;

	*key = NULL;
	len = read_generated_tls_psk(identity, key);
	if (len > 0)
		return len;
	len = read_tls_psk(identity, buf, sizeof(buf));
	if (len > 0) {
		*key = xmalloc(len);
		memcpy(*key, buf, len);
		return len;
	}
#ifdef HAVE_KEYUTILS
	key_serial_t keyring_id, psk;

	keyring_id = find_key_by_type_and_desc("keyring", ".nvme", 0);
	if (keyring_id < 0) {
		sd_info("psk identity '%s' not found", identity);
		return 0;
	}
	psk = keyctl_search(keyring_id, "psk", identity, 0);
	if (psk < 0) {
		sd_info("psk identity '%s' not found", identity);
		return 0;
	}
	len = keyctl_read_alloc(psk, key);
	if (len < 0) {
		sd_warn("failed to read key %d", psk);
		*key = NULL;
		return 0;
	}
	return len;
#else
	sd_info("psk identity '%s' not found", identity);
	return 0;
#endif
}

/*
 * Queue an event for nofuse_main()'s loop if the main thread is
 * not stopped. Returns '0' if the event has been queued, -ESHUTDOWN
 * otherwise.
 */
static int nofuse_queue_event(struct nofuse_event *ev)
{
	bool added = true;

	sd_mutex_lock(&this_ctx->event_lock);
	if (uatomic_read(&stopped) > 1)
		added = false;
	else
		list_add_tail(&ev->node, &this_ctx->event_list);
	sd_mutex_unlock(&this_ctx->event_lock);

	if (!added)
		return -ESHUTDOWN;

	eventfd_write(this_ctx->event_evtfd, 1);
	return 0;
}

void nvmet_notify_acl_change(uint32_t vid, uint32_t old_acl, uint32_t new_acl)
{
	struct nofuse_event *ev;

	if (!this_ctx)
		return;

	ev = xmalloc(sizeof(*ev));
	ev->vid = vid;
	ev->old_acl = old_acl;
	ev->new_acl = new_acl;
	ev->type = NOFUSE_EVENT_ACL_CHANGE;

	if (nofuse_queue_event(ev) < 0)
		free(ev);
}

void nvmet_notify_node_change(const struct sd_node *node, bool joined)
{
	struct nofuse_event *ev;

	if (!this_ctx)
		return;

	ev = xmalloc(sizeof(*ev));
	ev->type = NOFUSE_EVENT_NODE_CHANGE;
	ev->sd_node = *node;
	ev->joined = joined;

	if (nofuse_queue_event(ev) < 0)
		free(ev);
}

void nvmet_notify_member_change(uint32_t acl)
{
	struct nofuse_event *ev;

	if (!this_ctx)
		return;

	ev = xmalloc(sizeof(*ev));
	ev->type = NOFUSE_EVENT_MEMBER_CHANGE;
	ev->new_acl = acl;

	if (nofuse_queue_event(ev) < 0)
		free(ev);
}

void nvmet_notify_vdi_delete(uint32_t vid)
{
	struct nofuse_event *ev;

	if (!this_ctx)
		return;

	ev = xzalloc(sizeof(*ev));
	ev->type = NOFUSE_EVENT_VDI_DELETE;
	ev->vid = vid;

	if (nofuse_queue_event(ev) < 0)
		free(ev);
}

/*
 * Notify the hosts connected to this node of a change of the reservation
 * of VDI 'vid', see resv_apply().  Called from the main thread, which
 * mustn't wait for the locks of the controllers.
 */
void nvmet_notify_resv(uint32_t vid, const struct resv_events *resv)
{
	struct nofuse_event *ev;

	if (!this_ctx)
		return;

	ev = xzalloc(sizeof(*ev));
	ev->type = NOFUSE_EVENT_RESV;
	ev->vid = vid;
	ev->resv = *resv;

	if (nofuse_queue_event(ev) < 0)
		free(ev);
}

/*
 * The header of namespace VDI 'vid' has changed, see SD_OP_NOTIFY_NS_CHANGE:
 * pick up its size and LBA format.  Called from the main thread.
 */
void nvmet_notify_ns_change(uint32_t vid)
{
	struct nofuse_event *ev;

	if (!this_ctx)
		return;

	ev = xzalloc(sizeof(*ev));
	ev->type = NOFUSE_EVENT_NS_CHANGE;
	ev->vid = vid;

	if (nofuse_queue_event(ev) < 0)
		free(ev);
}

/*
 * Update the size and the LBA size of 'ns' from 'hdr', a recent copy of
 * the header of its VDI.  Returns true if either changed, and the hosts
 * need to be told with a Namespace Attribute Changed event.
 */
bool nvmet_update_ns_format(struct nofuse_namespace *ns,
			    const struct sd_inode_header *hdr)
{
	unsigned int blksize = 1U << ns_lba_shift(hdr);
	bool changed;

	sd_mutex_lock(&ns->inode_lock);
	changed = ns->size != hdr->vdi_size || ns->blksize != blksize;
	ns->size = hdr->vdi_size;
	ns->blksize = blksize;
	ns->inode->header.vdi_size = hdr->vdi_size;
	ns->inode->header.nvme_lba_shift = hdr->nvme_lba_shift;
	sd_mutex_unlock(&ns->inode_lock);
	return changed;
}

static void process_ns_change_event(struct nofuse_event *ev)
{
	struct nofuse_namespace *ns, **found = NULL;
	struct sd_inode_header *hdr;
	int nr = 0, ret;

	sd_mutex_lock(&this_ctx->ns_lock);
	rb_for_each_entry(ns, &this_ctx->ns_root, rb) {
		if (ns->vid != ev->vid)
			continue;
		refcount_inc(&ns->refcnt);
		found = xrealloc(found, (nr + 1) * sizeof(*found));
		found[nr++] = ns;
	}
	sd_mutex_unlock(&this_ctx->ns_lock);
	if (!nr)
		return;

	hdr = xzalloc(SD_INODE_HEADER_SIZE);
	ret = sd_read_object(vid_to_vdi_oid(ev->vid), (char *)hdr,
			     SD_INODE_HEADER_SIZE, 0);
	if (ret != SD_RES_SUCCESS)
		sd_err("failed to read the inode of VDI %"PRIx32": %s",
		       ev->vid, sd_strerror(ret));

	for (int i = 0; i < nr; i++) {
		ns = found[i];
		if (ret == SD_RES_SUCCESS && ns->vid == ev->vid &&
		    nvmet_update_ns_format(ns, hdr)) {
			sd_info("NSID %u of ACL %"PRIx32": size %zu, "
				"LBA size %u", ns->nsid, ns->subsys_id,
				ns->size, ns->blksize);
			raise_ns_changed_aen(ns->subsys, ns->nsid);
		}
		put_namespace(ns);
	}
	free(hdr);
	free(found);
}

static void process_resv_event(struct nofuse_event *ev)
{
	struct nofuse_namespace *ns, **found = NULL;
	int nr = 0;

	sd_mutex_lock(&this_ctx->ns_lock);
	rb_for_each_entry(ns, &this_ctx->ns_root, rb) {
		if (ns->vid != ev->vid)
			continue;
		refcount_inc(&ns->refcnt);
		found = xrealloc(found, (nr + 1) * sizeof(*found));
		found[nr++] = ns;
	}
	sd_mutex_unlock(&this_ctx->ns_lock);

	for (int i = 0; i < nr; i++) {
		raise_resv_aen(found[i]->subsys, found[i]->nsid, &ev->resv);
		put_namespace(found[i]);
	}
	free(found);
}

void nvmet_notify_recovery_change(bool recovery)
{
	if (!this_ctx)
		return;

	if (recovery)
		uatomic_set_true(&this_ctx->in_recovery);
	else
		uatomic_set_false(&this_ctx->in_recovery);
}

bool nofuse_node_in_recovery(void)
{
	if (!this_ctx || uatomic_read(&stopped) > 1)
		return true;
	return uatomic_is_true(&this_ctx->in_recovery);
}

unsigned int nofuse_genctr(void)
{
	return uatomic_read(&genctr);
}

static void process_acl_event(struct nofuse_event *ev)
{
	if (ev->new_acl) {
		struct nofuse_subsystem *subsys;
		int ret;

		subsys = lookup_subsystem_by_id(ev->new_acl);
		if (!subsys) {
			sd_warn("subsystem %"PRIx32" not registered",
				ev->new_acl);
			return;
		}
		ret = register_namespace(subsys, ev->vid);
		if (ret == -EAGAIN)
			this_ctx->rescan_subsystems = true;
		else if (ret < 0)
			sd_err("failed to register namespace %"PRIx32
			       " with nvmet", ev->vid);
		put_subsystem(subsys);
	} else if (unregister_namespace(ev->old_acl, ev->vid, true) < 0)
		sd_err("failed to unregister namespace %"PRIx32
		       " with nvmet", ev->vid);
}

static void change_subsys_cntlid(struct nofuse_subsystem *subsys,
				unsigned int nr_zones)
{
	int cntlid_range, cntlid_min, cntlid_max;

	cntlid_range = 65520 / nr_zones;
	cntlid_min = (sys->this_node.zone * cntlid_range) + 1;
	cntlid_max = cntlid_min + cntlid_range - 1;
	if (cntlid_max >= 65520)
		cntlid_max = 65519;
	sd_debug("restricting cntlid for subsystem '%s' (%d zones) to %u-%u",
		 subsys->nqn, nr_zones, cntlid_min, cntlid_max);
	/*
	 * Always apply the new range, not just when it shrinks: on initial
	 * registration subsys->cntlid_min/cntlid_max are still zero, so a
	 * guard here would skip setting them and leave cntlid allocation
	 * stuck at the empty [0, 0) range forever.
	 */
	terminate_stale_ctrls(subsys, cntlid_min, cntlid_max);
}

static int scan_subsystems(void);

/*
 * The NQN of the discovery subsystem (ID 0): a unique one from the cluster
 * UUID if the cluster has one, which is the same on every node, so that hosts
 * can tell this cluster's discovery controllers from others.  Otherwise the
 * well-known discovery NQN, which hosts may connect with in either case (see
 * connect_queue()), and which is the NQN in disc_subsys->nqn.
 *
 * Taken from the cluster info whenever needed, so it is there once the
 * cluster is formatted, or this node has joined.  Reformatting the cluster
 * changes it, but that resets all subsystems anyway.
 */
void disc_nqn(char *nqn, size_t len)
{
	uint8_t uuid[16];
	char uuid_str[UUID_STR_LEN];

	if (!get_cluster_uuid(&sys->cinfo, uuid) || uuid_is_null(uuid)) {
		pstrcpy(nqn, len, NVME_DISC_SUBSYS_NAME);
		return;
	}
	uuid_unparse_lower(uuid, uuid_str);
	snprintf(nqn, len, "nqn.2014-08.org.nvmexpress:uuid:%s", uuid_str);
}

/* The NQN of 'subsys' to report to hosts, in 'nqn' */
void subsys_nqn(const struct nofuse_subsystem *subsys, char *nqn, size_t len)
{
	if (subsys->type == NVME_NQN_CUR)
		disc_nqn(nqn, len);
	else
		pstrcpy(nqn, len, subsys->nqn);
}

static void process_node_event(struct nofuse_event *ev)
{
	struct nofuse_subsystem *subsys;
	int nr_zones;

	sd_debug("node %s %s", node_to_str(&ev->sd_node),
		 ev->joined ? "joined" : "left");

	/*
	 * The vnodes moved, and with them the first vnode of VDI objects,
	 * which determines the ANA group of a namespace.
	 */
	sd_mutex_lock(&this_ctx->subsys_lock);
	rb_for_each_entry(subsys, &this_ctx->subsys_root, rb) {
		raise_ana_changed_aen(subsys);
	}
	sd_mutex_unlock(&this_ctx->subsys_lock);

	/* Only nodes running nvmet have a port in the discovery log */
	if (ev->sd_node.nid.io_port)
		update_disc_ports();

	if (this_ctx->rescan_subsystems) {
		sd_debug("rescanning for subsystems");
		if (scan_subsystems() < 0)
			sd_err("failed to register ACL VDIs");
	}

	nr_zones = cluster_nr_zones();
	sd_mutex_lock(&this_ctx->subsys_lock);
	rb_for_each_entry(subsys, &this_ctx->subsys_root, rb) {
		if (nr_zones > 0)
			change_subsys_cntlid(subsys, nr_zones);
	}
	sd_mutex_unlock(&this_ctx->subsys_lock);
}

/*
 * Disconnect the controllers of the hosts the ACL of the subsystem
 * doesn't allow, like check_allowed_hosts() refuses new connections.
 * An ACL without hosts allows any host, but a host just removed from the
 * ACL, which was 'old', is disconnected nevertheless; an ACL with
 * SD_VDI_FLAG_DENY set disconnects every host.  The I/O of these
 * controllers fails with a transport error, so the hosts retry it once
 * they may connect again.
 */
static void disconnect_disallowed_ctrls(struct nofuse_subsystem *subsys,
					const struct sd_inode_header *old)
{
	struct nofuse_ctrl *ctrl;

	sd_mutex_lock(&subsys->cntlid_mutex);
	list_for_each_entry(ctrl, &subsys->ctrl_list, node) {
		bool allowed = false, removed = false;
		int n;

		n = nofuse_check_allowed_hosts(subsys, ctrl->hostnqn, &allowed);
		count_allowed_hosts(old, ctrl->hostnqn, &removed);
		if (allowed || (!n && !removed))
			continue;
		sd_info("host '%s' no longer allowed for subsys '%s', "
			"disconnecting ctrl %u", ctrl->hostnqn,
			subsys->nqn, ctrl->cntlid);
		disconnect_ctrl_queues(ctrl, CTRL_STOP_FATAL);
	}
	sd_mutex_unlock(&subsys->cntlid_mutex);
}

/*
 * A snapshot or rollback replaced the VDI of 'ns' by 'new_vid', its new
 * working VDI, in the slot of its ACL (acl_replace_vdi()): the old one has
 * become a snapshot, which can't be written to any more.  Serve the new
 * one as the same namespace, which it is for the host: it took over the
 * UUID (see hand_over_uuid()), and the NSID is the same.  So it is
 * switched in place, rather than unregistered and registered again, which
 * would fail the commands in flight with an invalid namespace.  Commands
 * still writing to the old VDI fail with SD_RES_READONLY, which makes the
 * host retry them (see ns_readonly_status()).
 *
 * Returns -ENOENT if 'new_vid' isn't the new working VDI of the VDI of
 * 'ns', which then is a VDI of its own.
 */
static int replace_namespace_vdi(struct nofuse_namespace *ns,
				 uint32_t new_vid)
{
	uint32_t old_vid = ns->vid;
	struct sd_inode *inode;
	size_t len;
	unsigned int blksize;
	bool resized;
	int ret;

	inode = alloc_ns_inode();
	ret = read_ns_inode(new_vid, inode);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to read inode of VDI %"PRIx32": %s", new_vid,
		       sd_strerror(ret));
		free_ns_inode(inode);
		return -EAGAIN;
	}
	sd_mutex_lock(&ns->inode_lock);
	ret = strcmp(inode->header.name, ns->inode->header.name) ||
		inode->header.acl_id != ns->subsys_id ||
		vdi_is_snapshot(&inode->header) ? -ENOENT : 0;
	sd_mutex_unlock(&ns->inode_lock);
	if (ret < 0) {
		free_ns_inode(inode);
		return ret;
	}

	ret = lock_vdi(new_vid, ns->subsys_id, false);
	if (ret < 0) {
		free_ns_inode(inode);
		return -EAGAIN;
	}

	sd_mutex_lock(&ns->inode_lock);
	len = MAX(ns_inode_len(ns->inode), ns_inode_len(inode));
	memcpy(ns->inode, inode, len);
	uatomic_set(&ns->vid, new_vid);
	blksize = 1U << ns_lba_shift(&inode->header);
	resized = ns->size != inode->header.vdi_size ||
		ns->blksize != blksize;
	ns->size = inode->header.vdi_size;
	ns->blksize = blksize;
	uatomic_set(&ns->readonly_since, 0);
	sd_mutex_unlock(&ns->inode_lock);
	free_ns_inode(inode);

	sd_info("NSID %u of ACL %"PRIx32" switched from VDI %"PRIx32
		" to VDI %"PRIx32, ns->nsid, ns->subsys_id, old_vid, new_vid);
	if (lock_vdi(old_vid, ns->subsys_id, true) < 0)
		sd_warn("failed to unlock VDI %"PRIx32, old_vid);
	/* a rollback can change the size, and the LBA format */
	if (resized)
		raise_ns_changed_aen(ns->subsys, ns->nsid);
	return 0;
}

/*
 * Make the registered namespaces of 'subsys' match the VDIs in the slots of
 * its ACL: switch a namespace whose VDI was replaced by a snapshot or
 * rollback to the new working VDI, unregister the namespaces whose VDI was taken out of the ACL --
 * 'dog acl remove vdi' waits for that, as it releases the lock nvmet holds
 * on the VDI -- and register the VDIs of the ACL which are back in a slot
 * but have no namespace, as when 'acl remove vdi' failed and restored the
 * slot.  A VDI only gets registered if it belongs to the ACL, so a VDI
 * which is in a slot before its ACL id is set ('acl add vdi') is left to
 * the ACL change.
 */
static void sync_acl_namespaces(struct nofuse_subsystem *subsys,
				uint32_t nr_slots)
{
	struct nofuse_namespace *ns, **replaced = NULL;
	struct sd_inode_header *hdr;
	uint32_t *slots = NULL, *gone = NULL;
	int nr_gone = 0, nr_replaced = 0, ret;

	nr_slots = MIN(nr_slots, SD_INODE_DATA_INDEX);
	if (nr_slots) {
		slots = xmalloc(nr_slots * sizeof(*slots));
		ret = sd_read_object(vid_to_vdi_oid(subsys->id),
				     (char *)slots, nr_slots * sizeof(*slots),
				     data_vid_offset(0));
		if (ret != SD_RES_SUCCESS) {
			sd_err("failed to read VDIs of ACL %"PRIx32": %s",
			       subsys->id, sd_strerror(ret));
			free(slots);
			return;
		}
	}

	sd_mutex_lock(&this_ctx->ns_lock);
	rb_for_each_entry(ns, &this_ctx->ns_root, rb) {
		if (ns->subsys_id != subsys->id)
			continue;
		if (ns->nsid <= nr_slots && slots[ns->nsid - 1] == ns->vid) {
			/* still in its slot, nothing to register */
			slots[ns->nsid - 1] = 0;
			continue;
		}
		if (ns->nsid <= nr_slots && slots[ns->nsid - 1]) {
			/* another VDI in its slot, maybe its new one */
			refcount_inc(&ns->refcnt);
			replaced = xrealloc(replaced, sizeof(*replaced) *
					    (nr_replaced + 1));
			replaced[nr_replaced++] = ns;
			continue;
		}
		gone = xrealloc(gone, sizeof(*gone) * (nr_gone + 1));
		gone[nr_gone++] = ns->vid;
	}
	sd_mutex_unlock(&this_ctx->ns_lock);

	for (int i = 0; i < nr_replaced; i++) {
		ns = replaced[i];
		ret = replace_namespace_vdi(ns, slots[ns->nsid - 1]);
		if (!ret)
			slots[ns->nsid - 1] = 0;
		else if (ret == -EAGAIN) {
			/* keep the old one for now, try again later */
			slots[ns->nsid - 1] = 0;
			this_ctx->rescan_subsystems = true;
		}
		else {
			gone = xrealloc(gone, sizeof(*gone) * (nr_gone + 1));
			gone[nr_gone++] = ns->vid;
		}
		put_namespace(ns);
	}
	free(replaced);

	for (int i = 0; i < nr_gone; i++) {
		sd_info("VDI %"PRIx32" was taken out of ACL %"PRIx32
			", unregistering its namespace", gone[i], subsys->id);
		unregister_namespace(subsys->id, gone[i], true);
	}
	free(gone);

	hdr = xmalloc(sizeof(*hdr));
	for (uint32_t i = 0; i < nr_slots; i++) {
		if (!slots[i])
			continue;
		ret = sd_read_object(vid_to_vdi_oid(slots[i]), (char *)hdr,
				     sizeof(*hdr), 0);
		if (ret != SD_RES_SUCCESS || !hdr->name[0] ||
		    vdi_is_acl(hdr) || hdr->acl_id != subsys->id)
			continue;
		if (register_namespace(subsys, slots[i]) == -EAGAIN)
			this_ctx->rescan_subsystems = true;
	}
	free(hdr);
	free(slots);
}

static void process_member_event(struct nofuse_event *ev)
{
	struct nofuse_subsystem *subsys =
		lookup_subsystem_by_id(ev->new_acl);
	struct sd_inode_header *inode, *old = NULL;
	uint32_t max_data_id_nr = 0;
	int ret;

	if (!subsys)
		return;
	inode = xmalloc(sizeof(*inode));
	sd_mutex_lock(&subsys->inode_lock);
	ret = sd_read_object(vid_to_vdi_oid(subsys->id), (char *)inode,
					    SD_INODE_HEADER_SIZE, 0);
	if (ret != SD_RES_SUCCESS) {
		sd_warn("Failed to read ACL %"PRIx32" metadata", subsys->id);
	} else {
		max_data_id_nr = inode->max_data_id_nr;
		old = subsys->inode;
		subsys->inode = inode;
		inode = NULL;
	}
	sd_mutex_unlock(&subsys->inode_lock);
	free(inode);
	if (ret == SD_RES_SUCCESS) {
		disconnect_disallowed_ctrls(subsys, old);
		sync_acl_namespaces(subsys, max_data_id_nr);
	}
	free(old);
	put_subsystem(subsys);
}

/*
 * The ACL of the subsystem was deleted: nvmet_unregister_subsystem() took it
 * out of subsys_root, unregister its namespaces.  This needs cluster
 * requests, so it can't run on the main thread.
 */
static void process_subsys_remove_event(struct nofuse_event *ev)
{
	struct nofuse_namespace *ns;
	uint32_t *nsids = NULL;
	int nr = 0;

	sd_mutex_lock(&this_ctx->ns_lock);
	rb_for_each_entry(ns, &this_ctx->ns_root, rb) {
		if (ns->subsys_id != ev->old_acl)
			continue;
		nsids = xrealloc(nsids, sizeof(*nsids) * (nr + 1));
		nsids[nr++] = ns->vid;
	}
	sd_mutex_unlock(&this_ctx->ns_lock);

	for (int i = 0; i < nr; i++)
		unregister_namespace(ev->old_acl, nsids[i], !ev->formatted);
	free(nsids);
}

/* A VDI was deleted, unregister the namespace it backs, if any */
static uint32_t ns_subsys_of_vid(uint32_t vid)
{
	struct nofuse_namespace *ns;
	uint32_t subsys_id = 0;

	sd_mutex_lock(&this_ctx->ns_lock);
	rb_for_each_entry(ns, &this_ctx->ns_root, rb) {
		if (ns->vid == vid) {
			subsys_id = ns->subsys_id;
			break;
		}
	}
	sd_mutex_unlock(&this_ctx->ns_lock);
	return subsys_id;
}

static void process_vdi_delete_event(struct nofuse_event *ev)
{
	struct nofuse_event sync = {
		.type = NOFUSE_EVENT_MEMBER_CHANGE,
	};
	uint32_t subsys_id = ns_subsys_of_vid(ev->vid);

	if (!subsys_id)
		return;
	/*
	 * A rollback deletes the old working VDI once the new one has
	 * replaced it in its ACL slot ('dog vdi rollback'): if this node
	 * hasn't switched the namespace yet, do so now rather than take
	 * the namespace away.
	 */
	sync.new_acl = subsys_id;
	process_member_event(&sync);
	if (ns_subsys_of_vid(ev->vid))
		unregister_namespace(subsys_id, ev->vid, true);
}

static void process_nofuse_event(struct nofuse_event *ev)
{
	enum sd_status status;

	if (!this_ctx) {
		sd_warn("Ignoring event '%d', nvmet not running",
			ev->type);
		return;
	}
	status = sys_get_status();
	if (status == SD_STATUS_KILLED || status == SD_STATUS_SHUTDOWN) {
		sd_debug("sheep is %s, ignoring event '%d'",
			 status == SD_STATUS_KILLED ? "killed" : "shutdown",
			 ev->type);
		return;
	}
	uatomic_inc(&genctr);

	switch (ev->type) {
	case NOFUSE_EVENT_ACL_CHANGE:
		sd_debug("process 'ACL CHANGE' event");
		process_acl_event(ev);
		break;
	case NOFUSE_EVENT_NODE_CHANGE:
		sd_debug("process 'NODE CHANGE' event");
		process_node_event(ev);
		break;
	case NOFUSE_EVENT_MEMBER_CHANGE:
		sd_debug("process 'MEMBER CHANGE' event");
		process_member_event(ev);
		break;
	case NOFUSE_EVENT_SUBSYS_REMOVE:
		sd_debug("process 'SUBSYS REMOVE' event");
		process_subsys_remove_event(ev);
		break;
	case NOFUSE_EVENT_VDI_DELETE:
		sd_debug("process 'VDI DELETE' event");
		process_vdi_delete_event(ev);
		break;
	case NOFUSE_EVENT_RESV:
		sd_debug("process 'RESV' event");
		process_resv_event(ev);
		break;
	case NOFUSE_EVENT_NS_CHANGE:
		sd_debug("process 'NS CHANGE' event");
		process_ns_change_event(ev);
		break;

	default:
		sd_warn("Unhandled event %d", ev->type);
		break;
	}
}

int nvmet_register_subsystem(uint32_t subsys_id, const char *subsysnqn)
{
	struct nofuse_subsystem *new, *subsys;
	int nr_zones;

	if (!this_ctx) {
		sd_warn("%s: ignoring for subsystem '%s', nvmet not running",
			__func__, subsysnqn);
		return 0;
	}
	if (uatomic_read(&stopped) > 1) {
		sd_warn("%s: ignoring for subsystem '%s', nvmet stopped",
			__func__, subsysnqn);
		return -ESHUTDOWN;
	}
	subsys = xzalloc(sizeof(*subsys));
	strcpy(subsys->nqn, subsysnqn);
	subsys->id = subsys_id;
	subsys->type = NVME_NQN_NVM;
	subsys->recycle_vid = sys->cinfo.flags & SD_CLUSTER_FLAG_RECYCLE_VID;
	subsys->wce = sys->nosync;
	subsys->qid_max = NVMF_NUM_QUEUES;
	sd_init_mutex(&subsys->inode_lock);
	sd_init_mutex(&subsys->cntlid_mutex);
	INIT_LIST_HEAD(&subsys->ctrl_list);
	/* the reference of subsys_root */
	refcount_set(&subsys->refcnt, 1);

	sd_mutex_lock(&this_ctx->subsys_lock);
	new = rb_insert(&this_ctx->subsys_root, subsys, rb, subsys_cmp);
	if (new) {
		sd_debug("update subsystem '%s' (%06x)", new->nqn, new->id);
		put_subsystem(subsys);
		subsys = new;
	} else
		sd_debug("register subsystem '%s' (%06x)",
			 subsys->nqn, subsys->id);
	/* keep it while changing the cntlid range below */
	refcount_inc(&subsys->refcnt);
	sd_mutex_unlock(&this_ctx->subsys_lock);

	nr_zones = cluster_nr_zones();
	if (nr_zones > 0)
		change_subsys_cntlid(subsys, nr_zones);
	put_subsystem(subsys);

	uatomic_inc(&genctr);
	return 0;
}

/*
 * Remove 'subsys', which the caller took out of subsys_root: its controllers
 * are disconnected and the nofuse thread unregisters its namespaces.  The
 * subsystem is freed once the last controller and namespace dropped their
 * references.
 */
static void remove_subsystem(struct nofuse_subsystem *subsys,
			     enum nofuse_ctrl_stop how)
{
	struct nofuse_event *ev;

	uatomic_inc(&genctr);

	disconnect_subsys_ctrls(subsys, how);

	ev = xzalloc(sizeof(*ev));
	ev->type = NOFUSE_EVENT_SUBSYS_REMOVE;
	ev->old_acl = subsys->id;
	ev->formatted = how == CTRL_STOP_SUBSYS_RESET;
	if (nofuse_queue_event(ev) < 0)
		free(ev);

	/* drop the reference of subsys_root */
	put_subsystem(subsys);
}

/*
 * Called on the main thread of every node when the ACL of the subsystem is
 * deleted.  New connections and lookups no longer find the subsystem.
 */
int nvmet_unregister_subsystem(uint32_t subsys_id, enum nofuse_ctrl_stop how)
{
	struct nofuse_subsystem *subsys;

	if (!this_ctx) {
		sd_warn("%s: ignoring for subsystem '%06x', nvmet not running",
			__func__, subsys_id);
		return 0;
	}
	if (uatomic_read(&stopped) > 1) {
		sd_warn("%s: ignoring for subsystem '%06x', nvmet stopped",
			__func__, subsys_id);
		return -ESHUTDOWN;
	}
	sd_debug("unregister subsystem %06x", subsys_id);
	sd_mutex_lock(&this_ctx->subsys_lock);
	subsys = __lookup_subsystem_by_id(subsys_id);
	if (!subsys) {
		sd_mutex_unlock(&this_ctx->subsys_lock);
		sd_warn("Subsystem '%06x' not found", subsys_id);
		return -ENODEV;
	}
	rb_erase(&subsys->rb, &this_ctx->subsys_root);
	sd_mutex_unlock(&this_ctx->subsys_lock);

	remove_subsystem(subsys, how);
	return 0;
}

/*
 * Called on the main thread of every node when the cluster is formatted,
 * which is an NVM Subsystem Reset of all subsystems: their ACLs go away with
 * all the other data, so remove them like nvmet_unregister_subsystem().
 * The discovery subsystem stays.
 *
 * The controllers of all subsystems have been reset before, and no host
 * could connect again since (see nvmet_subsys_reset_ctrls()): so let them
 * connect again once the subsystems are gone.
 */
void nvmet_reset_subsystems(void)
{
	struct nofuse_subsystem *subsys;
	int nr = 0;

	if (!this_ctx || uatomic_read(&stopped) > 1)
		return;

	sd_mutex_lock(&this_ctx->subsys_lock);
	rb_for_each_entry(subsys, &this_ctx->subsys_root, rb) {
		if (subsys->type == NVME_NQN_CUR)
			continue;
		rb_erase(&subsys->rb, &this_ctx->subsys_root);
		remove_subsystem(subsys, CTRL_STOP_SUBSYS_RESET);
		nr++;
	}
	sd_mutex_unlock(&this_ctx->subsys_lock);

	uatomic_set(&subsys_reset_start, 0);
	sd_notice("cluster formatted, reset %d subsystems", nr);
}

#define FOR_EACH_VDI(nr, vdis) FOR_EACH_BIT(nr, vdis, SD_NR_VDIS)

struct ns_candidate {
	uint32_t vid;
	uint32_t acl_id;
};

/*
 * Register the subsystems and namespaces of all ACLs.  Inodes which can't
 * be read, or namespaces which can't be registered before the cluster
 * membership is known, are skipped and rescan_subsystems is set, so the
 * next node change scans again; registering a subsystem or namespace twice
 * is harmless.
 *
 * Every inode header is read once: the subsystems are registered on the
 * way, the VDIs of an ACL once all subsystems are known, since an ACL
 * may come after its VDIs.
 */
static int register_subsystems(unsigned int agid)
{
	int ret, nr_failed = 0;
	uint32_t vid;
	struct sd_inode_header *inode = NULL;
	struct ns_candidate *ns = NULL;
	size_t nr_ns = 0, ns_size = 0;
	struct sd_req req;
	static DECLARE_BITMAP(vdi_inuse, SD_NR_VDIS);
	static DECLARE_BITMAP(vdi_deleted, SD_NR_VDIS);

	sd_init_req(&req, SD_OP_READ_VDIS);
	req.data_length = sizeof(vdi_inuse);
	ret = sheep_exec_req(&sys->this_node.nid, &req, vdi_inuse);
	if (ret < 0) {
		sd_err("failed execute READ_VDIS: %s", strerror(-ret));
		return ret;
	}

	if (ret != SD_RES_SUCCESS) {
		sd_err("error executing READ_VDIS: %s",
		       sd_strerror(ret));
		return -ECOMM;
	}

	sd_init_req(&req, SD_OP_READ_DEL_VDIS);
	req.data_length = sizeof(vdi_deleted);

	ret = sheep_exec_req(&sys->this_node.nid, &req, vdi_deleted);
	if (ret < 0) {
		sd_err("failed to execute READ_DEL_VDIS: %s", strerror(-ret));
		return ret;
	}
	if (ret != SD_RES_SUCCESS) {
		sd_err("error executing READ_DEL_VDIS: %s",
		       sd_strerror(ret));
		return -ECOMM;
	}

	FOR_EACH_VDI(vid, vdi_inuse) {
		struct nofuse_subsystem *subsys;
		uint64_t oid;

		if (!inode)
			inode = xmalloc(sizeof(*inode));

		if (test_bit(vid, vdi_deleted))
			continue;

		oid = vid_to_vdi_oid(vid);

		ret = sd_read_object(oid, (char *)inode,
				     SD_INODE_HEADER_SIZE, 0);
		if (ret != SD_RES_SUCCESS) {
			sd_debug("Failed to read inode header");
			nr_failed++;
			continue;
		}

		/* this VDI has been deleted, and no need to handle it */
		if (inode->name[0] == '\0' || vdi_is_member(inode))
			continue;
		/* A VDI of an ACL, registered once all ACLs are */
		if (!vdi_is_acl(inode)) {
			if (!inode->acl_id)
				continue;
			if (nr_ns == ns_size) {
				ns_size = ns_size ? ns_size * 2 : 64;
				ns = xrealloc(ns, ns_size * sizeof(*ns));
			}
			ns[nr_ns].vid = vid;
			ns[nr_ns].acl_id = inode->acl_id;
			nr_ns++;
			continue;
		}

		uatomic_inc(&genctr);

		ret = nvmet_register_subsystem(vid, inode->name);
		if (ret < 0) {
			sd_warn("Failed add subsystem '%s'", inode->name);
			continue;
		}
		subsys = lookup_subsystem_by_id(vid);
		if (!subsys) {
			sd_warn("subsystem %s not registered",
				inode->name);
			continue;
		}
		sd_mutex_lock(&subsys->inode_lock);
		if (subsys->inode)
			free(subsys->inode);
		subsys->inode = inode;
		sd_mutex_unlock(&subsys->inode_lock);

		put_subsystem(subsys);
		inode = NULL;
	}
	free(inode);

	for (size_t i = 0; i < nr_ns; i++) {
		struct nofuse_subsystem *subsys;

		subsys = lookup_subsystem_by_id(ns[i].acl_id);
		if (!subsys)
			continue;
		if (register_namespace(subsys, ns[i].vid) == -EAGAIN)
			nr_failed++;
		put_subsystem(subsys);
	}
	free(ns);

	this_ctx->rescan_subsystems = nr_failed > 0;
	if (this_ctx->rescan_subsystems)
		sd_info("%d namespaces could not be registered, scanning again"
			" on the next node change", nr_failed);
	return 0;
}

/*
 * Register the subsystems once this sheep is part of a formatted cluster,
 * and has collected the VDI bitmaps of the other nodes (see get_vdis()):
 * before, the inodes can't be read, and VDIs would be missed.  Otherwise
 * scan when this sheep joins: the node change is queued once sys->cinfo is
 * set and the VDI bitmaps are being collected.
 */
static int scan_subsystems(void)
{
	if (sys_get_status() != SD_STATUS_OK) {
		sd_debug("not joined a formatted cluster yet, scanning later");
		this_ctx->rescan_subsystems = true;
		return 0;
	}
	wait_get_vdis_done();
	return register_subsystems(this_ctx->portid);
}

/*
 * Free the context.  Must only be called once no other thread can reach it
 * anymore, ie after nofuse_main() has been joined (or was never started).
 */
static void nofuse_cleanup(void *arg)
{
	struct nofuse_context *ctx = arg;
	struct nofuse_event *ev, *next;
	struct nofuse_namespace *ns;
	struct nofuse_subsystem *subsys;

	list_for_each_entry_safe(ev, next, &ctx->event_list, node) {
		list_del(&ev->node);
		free(ev);
	}

	if (ctx->event_evtfd >= 0)
		close(ctx->event_evtfd);
	sd_destroy_mutex(&ctx->event_lock);

	/*
	 * Drop the tree references rather than freeing outright: an inode
	 * refresh read still in flight holds its own namespace reference
	 * (and the namespace one on its subsystem), and frees them once
	 * it completes.
	 */
	rb_for_each_entry(ns, &ctx->ns_root, rb) {
		rb_erase(&ns->rb, &ctx->ns_root);
		put_namespace(ns);
	}
	rb_for_each_entry(subsys, &ctx->subsys_root, rb) {
		rb_erase(&subsys->rb, &ctx->subsys_root);
		put_subsystem(subsys);
	}
	free(ctx);
}

static void nofuse_stop(void *arg)
{
	unsigned long old = uatomic_read(&stopped);

	/*
	 * Move to 'stopping', but never back from 'stopped': nofuse_exit()
	 * waits for nofuse_main() to set that.
	 */
	while (old < 2) {
		unsigned long cur = uatomic_cmpxchg(&stopped, old, 2);

		if (cur == old)
			break;
		old = cur;
	}
}

static void nofuse_main_exit(void *arg)
{
	nofuse_stop(arg);
	/* 'stopping' -> 'stopped' */
	uatomic_inc(&stopped);
}

static void *nofuse_main(void *arg)
{
	struct nofuse_context *ctx = arg;
	struct nofuse_subsystem *disc_subsys, *new;
	int ret, agid;
	struct nofuse_port *port = NULL;
	const char *tsas, *traddr;
	uint8_t transport;

	if (uatomic_read(&stopped) != 0) {
		sd_err("nvmet not initialized (status %ld)",
		       uatomic_read(&stopped));
		nofuse_main_exit(arg);
		return NULL;
	}
	/*
	 * Don't free the context when we exit: other threads, nofuse_exit()
	 * in particular, might still be using it.  Just mark nvmet as
	 * stopped so that no new events are queued, and tell nofuse_exit()
	 * that we are done; it frees the context once it has joined us.
	 */
	pthread_cleanup_push(nofuse_main_exit, arg);

	ctx->tls_keyring = tls_global_init();

	agid = sys->this_node.zone + 1;
	ctx->portid = agid;

	transport = nid_to_nvme_transport(&sys->this_node.nid, &tsas);
	traddr = addr_to_str(sys->this_node.nid.io_addr, 0);
	sd_debug("register nvmet '%s' port traddr '%s' trsvcid '%d'",
		 transport_type_to_str(sys->this_node.nid.io_type), traddr,
		 sys->this_node.nid.io_port);
	port = add_port(agid, transport, tsas, traddr,
			sys->this_node.nid.io_port, ctx->tls_keyring);
	if (!port) {
		sd_err("failed to add nvmet port");
		goto out_close;
	}

	disc_subsys = xzalloc(sizeof(*disc_subsys));
	if (!disc_subsys) {
		sd_err("out of memory allocating discovery subsystem");
		goto out_close;
	}
	strcpy(disc_subsys->nqn, NVME_DISC_SUBSYS_NAME);
	disc_subsys->type = NVME_NQN_CUR;
	disc_subsys->qid_max = 1;
	sd_init_mutex(&disc_subsys->inode_lock);
	sd_init_mutex(&disc_subsys->cntlid_mutex);
	INIT_LIST_HEAD(&disc_subsys->ctrl_list);
	/* the reference of subsys_root */
	refcount_set(&disc_subsys->refcnt, 1);
	/* ACL VDI IDs are never 0, so the discovery subsystem uses ID 0 */
	sd_mutex_lock(&ctx->subsys_lock);
	new = rb_insert(&ctx->subsys_root, disc_subsys,
			rb, subsys_cmp);
	sd_mutex_unlock(&ctx->subsys_lock);
	if (new) {
		sd_warn("discovery subsystem already present");
		free(disc_subsys);
		disc_subsys = new;
	}

	ret = scan_subsystems();
	if (ret < 0) {
		sd_err("failed to register ACL VDIs");
		goto out_close;
	}

	pthread_cleanup_push(nofuse_stop, arg);

	uatomic_inc(&stopped);
	ret = start_port(port);
	if (ret) {
		sd_err("failed to start nvmet port");
		goto out_stop;
	}

	/*
	 * Stay alive to process ACL-change events queued by
	 * nvmet_notify_acl_change() (called from the main thread of
	 * every node via cluster_alter_vdi_acl_main()); that thread
	 * cannot do this work itself since it involves blocking
	 * cluster round-trips (sd_read_object()).
	 */
	while (uatomic_read(&stopped) == 1) {
		struct pollfd pfd = { .fd = ctx->event_evtfd, .events = POLLIN };
		struct nofuse_event *ev, *next;
		LIST_HEAD(pending);
		eventfd_t val;

		ret = poll(&pfd, 1, 1000);
		if (ret < 0) {
			if (errno == EINTR)
				continue;
			sd_err("nofuse event poll failed: %m");
			break;
		}
		if (ret == 0)
			continue;

		eventfd_read(ctx->event_evtfd, &val);

		sd_mutex_lock(&ctx->event_lock);
		list_splice_init(&ctx->event_list, &pending);
		sd_mutex_unlock(&ctx->event_lock);

		list_for_each_entry_safe(ev, next, &pending, node) {
			list_del(&ev->node);
			process_nofuse_event(ev);
			free(ev);
		}
	}

out_stop:
	pthread_cleanup_pop(1);
	/*
	 * Subsystems and namespaces are left in place: nofuse_cleanup()
	 * drops them, namespaces before the subsystems they reference.
	 */
out_close:
	if (port) {
		nvmet_shutdown_ctrls();
		stop_port(port);
		del_port(port);
	}
	pthread_cleanup_pop(1);
	return NULL;
}

int nofuse_init(void)
{
	const struct node_id *nid = &sys->this_node.nid;
	struct nofuse_context *ctx;
	int err;

	/* Indicate that we are starting up */
	uatomic_set(&stopped, 0);

	ctx = malloc(sizeof(struct nofuse_context));
	if (!ctx) {
		uatomic_set(&stopped, 2);
		return -1;
	}
	memset(ctx, 0, sizeof(struct nofuse_context));

	switch (nid->io_type) {
	case IO_TRANSPORT_TYPE_TCP:
	case IO_TRANSPORT_TYPE_ROCE:
	case IO_TRANSPORT_TYPE_ROCEV2:
	case IO_TRANSPORT_TYPE_IWARP:
	case IO_TRANSPORT_TYPE_IB:
		break;
	default:
		sd_err("Invalid transport type %u", nid->io_type);
		free(ctx);
		nofuse_stop(NULL);
		return -1;
	}
	INIT_RB_ROOT(&ctx->ns_root);
	sd_init_mutex(&ctx->ns_lock);
	INIT_RB_ROOT(&ctx->subsys_root);
	sd_init_mutex(&ctx->subsys_lock);
	INIT_LIST_HEAD(&ctx->event_list);
	sd_init_mutex(&ctx->event_lock);
	ctx->event_evtfd = eventfd(0, EFD_NONBLOCK);
	if (ctx->event_evtfd < 0) {
		sd_err("failed to create nofuse event eventfd: %m");
		nofuse_stop(NULL);
		nofuse_cleanup(ctx);
		return -1;
	}

	this_ctx = ctx;

	err = sd_thread_create("nofuse", &this_ctx->thread, nofuse_main,
			       this_ctx);
	if (err) {
		sd_err("failed to create nofuse thread: %s", strerror(err));
		nofuse_stop(NULL);
		this_ctx = NULL;
		nofuse_cleanup(ctx);
		return -1;
	}
	sd_info("start NVMe frontend (options%s%s)",
		sys->nosync ? " nosync" : "",
		sys->all_nodes_optimized ? " optimized" : "");
	return 0;
}

void nofuse_exit(void)
{
	struct nofuse_context *ctx = this_ctx;

	nofuse_stop(NULL);

	/*
	 * nofuse_main() tears down the port, in its
	 * own thread, once it notices 'stopped'. so just
	 * wait for it to finish.  nofuse_main() never frees
	 * the context, so it stays valid until we free it
	 * here, after the join.
	 */
	if (!ctx)
		return;

	eventfd_write(ctx->event_evtfd, 1);

	/*
	 * nofuse_main() might be blocked in a request to this very sheep
	 * (eg sd_read_object() while processing an event),
	 * and those requests are served by the main event loop, ie by us.
	 * Keep the event loop running until the thread is done, otherwise
	 * we would deadlock in the join below.  With the sheep being killed
	 * or shut down any such request is failed immediately.
	 */
	while (uatomic_read(&stopped) < 3)
		event_loop(100);
	sd_thread_join(ctx->thread, NULL);

	this_ctx = NULL;
	nofuse_cleanup(ctx);
}
