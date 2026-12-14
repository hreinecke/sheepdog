/*
 * Copyright (C) 2009-2011 Nippon Telegraph and Telephone Corporation.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#include <urcu-bp.h>

#include "sheep_priv.h"

struct node {
	struct sd_node ent;
	struct list_node list;
};

struct get_vdis_work {
	struct work work;
	DECLARE_BITMAP(vdi_inuse, SD_NR_VDIS);
	DECLARE_BITMAP(vdi_deleted, SD_NR_VDIS);
	struct sd_node joined;
	struct rb_root nroot;
	int epoch;
};

static struct sd_mutex wait_vdis_lock = SD_MUTEX_INITIALIZER;
static struct sd_cond wait_vdis_cond = SD_COND_INITIALIZER;
static refcnt_t nr_get_vdis_works;


/*
 * The current vnode information.
 *
 * Only the main thread replaces it, see set_vnode_info(), but any thread may
 * take a reference with get_vnode_info().  The pointer itself holds one
 * reference, which is only dropped once an RCU grace period has elapsed, so a
 * reader which loaded the old pointer can still safely grab it.
 */
static struct vnode_info *current_vnode_info;
/*
 * The local cluster requests waiting for their block or notify event, in the
 * order they were sent; only accessed from the main thread, the cluster
 * driver calls the event handlers from there.
 */
static main_thread(struct list_head *) pending_block_list;
static main_thread(struct list_head *) pending_notify_list;

bool wildcard_recovery;

static const char *sd_status_names[] = {
	[SD_STATUS_OK] = "ok",
	[SD_STATUS_WAIT] = "wait",
	[SD_STATUS_SHUTDOWN] = "shutdown",
	[SD_STATUS_KILLED] = "killed",
	[SD_STATUS_INVALID] = "invalid",
};

const char *sd_status_to_string(enum sd_status status)
{
	if (status < ARRAY_SIZE(sd_status_names))
		return sd_status_names[status];
	return NULL;
}

enum sd_status sd_string_to_status(const char *str)
{
	int s;

	for (s = 0; s < ARRAY_SIZE(sd_status_names); s++) {
		if (!sd_status_names[s])
			continue;
		if (!strcmp(sd_status_names[s], str))
			return s;
	}
	return SD_STATUS_INVALID;
}

int get_zones_nr_from(struct rb_root *nroot)
{
	int nr_zones = 0, j;
	uint32_t zones[SD_MAX_COPIES];
	struct sd_node *n;

	rb_for_each_entry(n, nroot, rb) {
		/*
		 * Only count zones that actually store data, pure gateways
		 * don't contribute to the redundancy level.
		 */
		if (!n->nr_vnodes)
			continue;

		for (j = 0; j < nr_zones; j++) {
			if (n->zone == zones[j])
				break;
		}

		if (j == nr_zones) {
			zones[nr_zones] = n->zone;
			if (++nr_zones == ARRAY_SIZE(zones))
				break;
		}
	}

	return nr_zones;
}

/*
 * Grab an additional reference to the passed in vnode info.
 *
 * The caller must already hold a reference to vnode_info, this function must
 * only be used to grab an additional reference from code that wants the
 * vnode information to outlive the request structure.
 */
struct vnode_info *grab_vnode_info(struct vnode_info *vnode_info)
{
	refcount_inc(&vnode_info->refcnt);
	return vnode_info;
}

/*
 * Get a reference to the currently active vnode information structure.
 * This can be called from any thread, and returns NULL if the cluster is not
 * started yet.
 */
struct vnode_info *get_vnode_info(void)
{
	struct vnode_info *cur_vinfo;

	rcu_read_lock();
	cur_vinfo = rcu_dereference(current_vnode_info);
	if (cur_vinfo)
		grab_vnode_info(cur_vinfo);
	rcu_read_unlock();

	return cur_vinfo;
}

/*
 * The current vnode information as seen by the main thread.  As the main
 * thread is the only one replacing it, no reference is needed as long as the
 * caller doesn't call set_vnode_info() while using it.
 */
static main_fn struct vnode_info *main_vnode_info(void)
{
	assert(is_main_thread());
	return current_vnode_info;
}

/* Release a reference to the current vnode information. */
void put_vnode_info(struct vnode_info *vnode_info)
{
	if (vnode_info) {
		if (refcount_dec(&vnode_info->refcnt) == 0) {
			rb_destroy(&vnode_info->vroot, struct sd_vnode, rb);
			rb_destroy(&vnode_info->nroot, struct sd_node, rb);
			free(vnode_info);
		}
	}
}

struct vnode_info_rcu {
	struct rcu_head rcu;
	struct vnode_info *vinfo;
};

static void put_vnode_info_rcu(struct rcu_head *head)
{
	struct vnode_info_rcu *vr = container_of(head, struct vnode_info_rcu,
						 rcu);

	put_vnode_info(vr->vinfo);
	free(vr);
}

/*
 * Make 'new' the current vnode information, taking over the reference of the
 * caller.
 *
 * Returns the previous vnode information with a reference the caller has to
 * drop; the reference held by current_vnode_info itself is only dropped after
 * a grace period, when no reader in get_vnode_info() can see it any more.
 */
static main_fn struct vnode_info *set_vnode_info(struct vnode_info *new)
{
	struct vnode_info *old = main_vnode_info();
	struct vnode_info_rcu *vr;

	rcu_assign_pointer(current_vnode_info, new);
	if (!old)
		return NULL;

	vr = xmalloc(sizeof(*vr));
	vr->vinfo = old;
	call_rcu(&vr->rcu, put_vnode_info_rcu);

	return grab_vnode_info(old);
}

/*
 * Whether the node is a current member of the cluster.
 *
 * do_get_vdis() runs in a worker and walks the node list which was handed to
 * it when it was queued.  A node can leave while that work is queued or
 * running, and the worker has to be able to tell a node which is simply gone
 * from one which is broken.
 */
static bool node_is_member(const struct sd_node *node)
{
	struct vnode_info *vinfo = get_vnode_info();
	bool member;

	member = vinfo && rb_search(&vinfo->nroot, node, rb, node_cmp);
	put_vnode_info(vinfo);

	return member;
}

static void recalculate_vnodes(struct rb_root *nroot)
{
	int nr_non_gateway_nodes = 0;
	uint64_t avg_size = 0;
	struct sd_node *n;
	float factor;

	rb_for_each_entry(n, nroot, rb) {
		if (n->space) {
			avg_size += n->space;
			nr_non_gateway_nodes++;
		}
	}

	if (!nr_non_gateway_nodes)
		return;

	avg_size /= nr_non_gateway_nodes;

	rb_for_each_entry(n, nroot, rb) {
		factor = (float)n->space / (float)avg_size;
		n->nr_vnodes = rintf(SD_DEFAULT_VNODES * factor);
		sd_debug("node %s has %d vnodes, free space %" PRIu64,
			 node_to_str(n), n->nr_vnodes, n->space);
	}
}

struct vnode_info *alloc_vnode_info(const struct rb_root *nroot)
{
	struct vnode_info *vnode_info;
	struct sd_node *n;

	vnode_info = xzalloc(sizeof(*vnode_info));

	INIT_RB_ROOT(&vnode_info->vroot);
	INIT_RB_ROOT(&vnode_info->nroot);
	rb_for_each_entry(n, nroot, rb) {
		struct sd_node *new = xmalloc(sizeof(*new));
		*new = *n;
		if (unlikely(rb_insert(&vnode_info->nroot, new, rb, node_cmp)))
			panic("node hash collision");
		vnode_info->nr_nodes++;
	}

	if (is_cluster_autovnodes(&sys->cinfo))
		recalculate_vnodes(&vnode_info->nroot);

	if (is_cluster_diskmode(&sys->cinfo))
		disks_to_vnodes(&vnode_info->nroot, &vnode_info->vroot);
	else
		nodes_to_vnodes(&vnode_info->nroot, &vnode_info->vroot);
	vnode_info->nr_zones = get_zones_nr_from(&vnode_info->nroot);
	refcount_set(&vnode_info->refcnt, 1);
	return vnode_info;
}

struct vnode_info *get_vnode_info_epoch(uint32_t epoch,
					struct vnode_info *cur_vinfo)
{
	struct sd_node nodes[SD_MAX_NODES];
	struct rb_root nroot = RB_ROOT;
	int nr_nodes = 0, ret;

	ret = epoch_log_read(epoch, nodes, sizeof(nodes), &nr_nodes);
	if (ret != SD_RES_SUCCESS) {
		ret = epoch_log_read_remote(epoch, nodes, sizeof(nodes),
						 &nr_nodes, NULL, cur_vinfo);
		if (ret != SD_RES_SUCCESS)
			return NULL;
	}
	for (int i = 0; i < nr_nodes; i++)
		if (rb_insert(&nroot, &nodes[i], rb, node_cmp))
			panic("vnode %d hash collision", i);

	return alloc_vnode_info(&nroot);
}

int get_nodes_epoch(uint32_t epoch, struct vnode_info *cur_vinfo,
		    struct sd_node *nodes, int len)
{
	int nr_nodes = 0, ret;

	ret = epoch_log_read(epoch, nodes, len, &nr_nodes);
	if (ret != SD_RES_SUCCESS)
		epoch_log_read_remote(epoch, nodes, len, &nr_nodes,
				NULL, cur_vinfo);
	return nr_nodes;
}

int local_get_node_list(const struct sd_req *req, struct sd_rsp *rsp,
			void *data, const struct sd_node *sender)
{
	int nr_nodes;
	struct vnode_info *cur_vinfo = get_vnode_info();

	if (cur_vinfo) {
		int ret;

		nr_nodes = cur_vinfo->nr_nodes;
		ret = nodes_to_buffer(&cur_vinfo->nroot, data,
				      req->data_length);
		if (ret < 0) {
			sd_warn("response buffer too small, %d bytes missing",
				-ret);
			return SD_RES_BUFFER_SMALL;
		}
		rsp->data_length = nr_nodes * sizeof(struct sd_node);
		rsp->node.nr_nodes = nr_nodes;

		put_vnode_info(cur_vinfo);
	} else {
		rsp->node.nr_nodes = 0;
	}

	return SD_RES_SUCCESS;
}

/* Indicator if a cluster operation is currently running. */
static bool cluster_op_running;

static struct vdi_op_message *prepare_cluster_msg(struct request *req,
		size_t *sizep)
{
	struct vdi_op_message *msg;
	size_t size;

	if (has_process_main(req->op) && req->rq.flags & SD_FLAG_CMD_WRITE)
		/* notify data that was received from the sender */
		size = sizeof(*msg) + req->rq.data_length;
	else
		/* notify data that was set in process_work */
		size = sizeof(*msg) + req->rp.data_length;

	sd_assert(size <= SD_MAX_EVENT_BUF_SIZE);

	msg = xzalloc(size);
	memcpy(&msg->req, &req->rq, sizeof(struct sd_req));
	memcpy(&msg->rsp, &req->rp, sizeof(struct sd_rsp));

	if (has_process_main(req->op) && size > sizeof(*msg))
		memcpy(msg->data, req->data, size - sizeof(*msg));

	*sizep = size;
	return msg;
}

static void cluster_op_done(struct work *work)
{
	struct request *req = container_of(work, struct request, work);
	struct vdi_op_message *msg;
	size_t size;
	int ret = SD_RES_SUCCESS;

	if (req->status == REQUEST_DROPPED)
		goto drop;

	sd_debug("%s (%p)", op_name(req->op), req);

	msg = prepare_cluster_msg(req, &size);

	ret = sys->cdrv->unblock(msg, size);
	if (ret != SD_RES_SUCCESS) {
		/*
		 * Failed to unblock, shoot myself to let other sheep
		 * unblock the event.
		 */
		sd_emerg("Failed to unblock, %s, exiting.", sd_strerror(ret));
		goto drop;
	}

	free(msg);
	req->status = REQUEST_DONE;
	return;
drop:
	sd_warn("%s (%p) dropped", op_name(req->op), req);
	list_del(&req->pending_list);
	req->rp.result = SD_RES_CLUSTER_ERROR;
	put_request(req);
	cluster_op_running = false;
	if (ret != SD_RES_SUCCESS) {
		leave_cluster();
		sys_set_status(SD_STATUS_KILLED);
	}
}

/*
 * Perform a blocked cluster operation if we were the node requesting it
 * and do not have any other operation pending.
 *
 * If this method returns false the caller must call the method again for
 * the same event once it gets notified again.
 *
 * Must run in the main thread as it accesses unlocked state like
 * sys->pending_list.
 */
main_fn bool sd_block_handler(const struct sd_node *sender)
{
	struct request *req = NULL;
	struct list_head *l;

	if (!node_is_local(sender))
		return false;
	if (cluster_op_running)
		return false;

	cluster_op_running = true;

	l = main_thread_get(pending_block_list);
	if (!list_empty(l))
		req = list_first_entry(l, struct request,
				       pending_list);
	if (!req) {
		sd_warn("empty block list");
		cluster_op_running = false;
		return false;
	}
	req->work.fn = do_process_work;
	req->work.done = cluster_op_done;

	queue_work(sys->block_wqueue, &req->work);
	req->status = REQUEST_QUEUED;
	return true;
}

/*
 * Execute a cluster operation by letting the cluster driver send it to all
 * nodes in the cluster.
 *
 * Must run in the main thread as it access unlocked state like
 * sys->pending_list.
 */
main_fn void queue_cluster_request(struct request *req)
{
	struct request *tmp;
	int ret;

	sd_debug("%s (%p)", op_name(req->op), req);

	if (has_process_work(req->op)) {
		list_add_tail(&req->pending_list,
			      main_thread_get(pending_block_list));
		ret = sys->cdrv->block();
		if (ret != SD_RES_SUCCESS) {
			sd_err("failed to broadcast block to cluster, %s",
			       sd_strerror(ret));
			list_for_each_entry(tmp,
					    main_thread_get(pending_block_list),
					    pending_list) {
				if (tmp == req) {
					list_del(&req->pending_list);
					break;
				}
			}
			goto error;
		}
	} else {
		struct vdi_op_message *msg;
		size_t size;

		msg = prepare_cluster_msg(req, &size);
		msg->rsp.result = SD_RES_SUCCESS;

		list_add_tail(&req->pending_list,
			      main_thread_get(pending_notify_list));
		ret = sys->cdrv->notify(msg, size);
		if (ret != SD_RES_SUCCESS) {
			sd_err("failed to broadcast notify to cluster, %s",
			       sd_strerror(ret));
			list_for_each_entry(tmp,
					    main_thread_get(pending_notify_list),
					    pending_list) {
				if (tmp == req) {
					list_del(&req->pending_list);
					break;
				}
			}
			goto error;
		}
		free(msg);
	}
	req->status = REQUEST_INIT;
	return;
error:
	req->rp.result = ret;
	put_request(req);
}

/*
 * Concurrent recovery workers, each recovering a different object, can
 * all land here for the same missing historical epoch at once -- both
 * get_vnode_info_epoch() and rollback_vnode_info() (via get_nodes_epoch())
 * call this function directly from per-object recovery work. Without
 * serializing them, the update_epoch_log() call below races on the same
 * "<epoch>.json.tmp" path (it passes force_create=true to
 * atomic_create_and_write(), so one caller's unlink-and-recreate can steal
 * the temp file out from under another's in-flight write), which shows up
 * as a stray "failed to rename ... No such file or directory" error.
 * Harmless to the in-memory result (each caller still has its own
 * correctly fetched 'nodes' array), but it wastes the remote fetch and
 * leaves the on-disk cache file missing, forcing every future caller to
 * refetch it remotely again. Serializing the whole fetch-and-persist
 * sequence lets later callers find the first one's freshly cached copy
 * locally (via epoch_log_read(), before ever reaching here) instead of
 * racing to write it themselves.
 */
static struct sd_mutex epoch_log_remote_lock = SD_MUTEX_INITIALIZER;

/*
 * Fetch the epoch log 'epoch' from the first member of 'vinfo' which has
 * it.  Must be called with epoch_log_remote_lock held.
 */
static int do_epoch_log_read_remote(uint32_t epoch, struct sd_node *nodes,
				    int len, int *nr_nodes, time_t *timestamp,
				    struct vnode_info *vinfo)
{
	char *buf = xzalloc(len + sizeof(time_t));
	const struct sd_node *node;
	int ret;

	rb_for_each_entry(node, &vinfo->nroot, rb) {
		struct sd_req hdr;
		struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
		int nodes_len;

		if (node_is_local(node))
			continue;

		sd_init_req(&hdr, SD_OP_GET_EPOCH);
		hdr.data_length = len;
		hdr.obj.tgt_epoch = epoch;
		hdr.epoch = sys_epoch();
		ret = sheep_exec_req(&node->nid, &hdr, buf);
		if (ret < 0) {
			free(buf);
			return SD_RES_NETWORK_ERROR;
		}
		if (ret == SD_RES_BUFFER_SMALL) {
			free(buf);
			return ret;
		}
		if (ret != SD_RES_SUCCESS)
			continue;

		nodes_len = rsp->data_length - sizeof(*timestamp);
		memcpy((void *)nodes, buf, nodes_len);
		if (timestamp)
			memcpy(timestamp, buf + nodes_len, sizeof(*timestamp));
		free(buf);

		*nr_nodes = nodes_len / sizeof(struct sd_node);
		return SD_RES_SUCCESS;
	}

	free(buf);
	return SD_RES_NO_TAG;
}

int epoch_log_read_remote(uint32_t epoch, struct sd_node *nodes, int len,
					  int *nr_nodes, time_t *timestamp,
					  struct vnode_info *vinfo)
{
	int ret;

	sd_mutex_lock(&epoch_log_remote_lock);
	ret = do_epoch_log_read_remote(epoch, nodes, len, nr_nodes,
				       timestamp, vinfo);
	if (ret == SD_RES_SUCCESS)
		/* epoch file is missing in local node, try to create one */
		update_epoch_log(epoch, nodes, *nr_nodes);
	sd_mutex_unlock(&epoch_log_remote_lock);
	return ret;
}

static bool cluster_ctime_check(const struct cluster_info *cinfo)
{
	if (cinfo->epoch == 0 || sys->cinfo.epoch == 0)
		return true;

	if (cinfo->ctime != sys->cinfo.ctime) {
		sd_err("joining node ctime doesn't match: %" PRIu64 " vs %"
		       PRIu64, cinfo->ctime, sys->cinfo.ctime);
		return false;
	}

	return true;
}

/*
 * Check whether enough node members are gathered.
 *
 * Sheepdog can start automatically if and only if all the members in the latest
 * epoch are gathered.
 */
static bool enough_nodes_gathered(struct cluster_info *cinfo,
				  const struct sd_node *joining,
				  const struct rb_root *nroot,
				  size_t nr_nodes)
{
	for (int i = 0; i < cinfo->nr_nodes; i++) {
		const struct sd_node *key = cinfo->nodes + i, *n;

		n = rb_search(nroot, key, rb, node_cmp);
		if (n == NULL && !node_eq(key, joining)) {
			sd_debug("%s doesn't join yet", node_to_str(key));
			return false;
		}
	}

	sd_debug("all the nodes are gathered, %d, %zd", cinfo->nr_nodes,
		 nr_nodes);
	return true;
}

/*
 * We have to use memcpy because some cluster drivers like corosync can't
 * support to send the whole cluster_info structure.
 */
static void cluster_info_copy(struct cluster_info *dst,
			      const struct cluster_info *src)
{
	int len = offsetof(struct cluster_info, nodes) +
		src->nr_nodes * sizeof(struct sd_node);
	memcpy(dst, src, len);
}

static enum sd_status cluster_wait_check(const struct sd_node *joining,
					 const struct rb_root *nroot,
					 size_t nr_nodes,
					 struct cluster_info *cinfo)
{
	if (!cluster_ctime_check(cinfo)) {
		enum sd_status status = sys_get_status();
		sd_debug("joining node is invalid, status %s",
			 sd_status_to_string(status));
		return status;
	}

	if (cinfo->epoch > sys->cinfo.epoch) {
		sd_debug("joining node has a larger epoch, %" PRIu32 ", %"
			 PRIu32, cinfo->epoch, sys->cinfo.epoch);
		cluster_info_copy(&sys->cinfo, cinfo);
	}

	/*
	 * If we have all members from the last epoch log in the in-memory
	 * node list, we can set the cluster live now.
	 */
	if (sys->cinfo.epoch > 0 &&
	    enough_nodes_gathered(&sys->cinfo, joining, nroot, nr_nodes))
		return SD_STATUS_OK;

	return sys_get_status();
}

static int get_vdis_from(struct sd_node *node, int epoch)
{
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	struct vdi_state *vs = NULL;
	int i, ret;
	unsigned int rlen;
	int count;

	if (node_is_local(node))
		return SD_RES_SUCCESS;

#define DEFAULT_VDI_STATE_COUNT 512
	rlen = DEFAULT_VDI_STATE_COUNT * sizeof(struct vdi_state);
	vs = xzalloc(rlen);
retry:
	sd_init_req(&hdr, SD_OP_GET_VDI_COPIES);
	hdr.data_length = rlen;
	hdr.epoch = epoch;
	ret = sheep_exec_req(&node->nid, &hdr, (char *)vs);
	if (ret < 0)
		return SD_RES_NETWORK_ERROR;
	switch (ret) {
	case SD_RES_SUCCESS:
		break;
	case SD_RES_BUFFER_SMALL:
		rlen *= 2;
		vs = xrealloc(vs, rlen);
		goto retry;
	default:
		goto out;
	}

	count = rsp->data_length / sizeof(*vs);
	for (i = 0; i < count; i++) {
		atomic_set_bit(vs[i].vid, sys->vdi_inuse);
		if (vs[i].deleted)
			atomic_set_bit(vs[i].vid, sys->vdi_deleted);
		add_vdi_state_unordered(vs[i].vid, vs[i].acl, vs[i].nr_copies,
					vs[i].snapshot, vs[i].copy_policy,
					vs[i].block_size_shift,
					vs[i].parent_vid);
	}
out:
	free(vs);
	return ret;
}

/*
 * A sheep stops accepting connections as soon as it begins to shut down, which
 * is well before the cluster driver reports that it left.  Until the leave
 * event arrives we cannot tell such a node from one which is still a member
 * and merely unreachable, so give the event some seconds to show up.
 */
#define GET_VDIS_MAX_RETRY 10

/*
 * Collect the vdi bitmap of a peer, returning false only if the peer is still
 * a member of the cluster but doesn't answer.
 *
 * A node which has left has nothing for us to collect: the vdi bitmap is
 * cluster wide state which the remaining members carry as well, so leaving it
 * out doesn't give us an incomplete bitmap.
 */
static bool collect_vdis_from(struct get_vdis_work *w, struct sd_node *node)
{
	int retry;

	for (retry = 0; ; retry++) {
		/*
		 * Check this before every attempt, not just after a failed
		 * one: talking to a node which is already gone costs us a
		 * connect timeout, and the caller is blocking a join on us.
		 */
		if (!node_is_member(node)) {
			sd_warn("%s left the cluster, no vdi bitmap to get"
				" from it", node_to_str(node));
			return true;
		}

		if (retry > GET_VDIS_MAX_RETRY)
			return false;

		sd_debug("try to get vdi bitmap from %s at epoch %u",
			 node_to_str(node), w->epoch);

		if (get_vdis_from(node, w->epoch) == SD_RES_SUCCESS)
			return true;

		if (sys_epoch() != w->epoch) {
			/* the request was addressed at the wrong epoch */
			sd_warn("epoch changed, retrying");
			w->epoch = sys_epoch();
			continue;
		}

		sleep(1);
	}
}

static void do_get_vdis(struct work *work)
{
	struct get_vdis_work *w =
		container_of(work, struct get_vdis_work, work);
	struct sd_node *n;

	if (!node_is_local(&w->joined)) {
		if (!collect_vdis_from(w, &w->joined)) {
			if (sys_get_status() == SD_STATUS_OK)
				/*
				 * SD_STATUS_OK means enough zones are gathered,
				 * so failed vdi bitmap collection isn't
				 * critical
				 */
				sd_alert("failed to get vdi bitmap from %s",
					 node_to_str(&w->joined));
			else
				panic("failed to get vdi bitmap from %s",
				      node_to_str(&w->joined));
		}
		return;
	}

	rb_for_each_entry(n, &w->nroot, rb) {
		/* We should not fetch vdi_bitmap and copy list from myself */
		if (node_is_local(n))
			continue;

		if (!collect_vdis_from(w, n))
			/*
			 * It means this sheep has missing vdi bitmap, and
			 * reading bitmap from other sheep cannot be guaranteed
			 * to success.
			 *
			 * Inconsistency of vdi bitmap between nodes is deathly
			 * critical, so dying here is safer.
			 */
			panic("failed to get vdi bitmap from %s",
			      node_to_str(n));
		/*
		 * TODO: If the target node has a valid vdi bitmap (the node has
		 * already called do_get_vdis against all the nodes), we can
		 * exit this loop here.
		 */
	}
}

static void collect_cinfo(void);

static main_fn void get_vdis_done(struct work *work)
{
	struct get_vdis_work *w =
		container_of(work, struct get_vdis_work, work);

	sd_mutex_lock(&wait_vdis_lock);
	refcount_dec(&nr_get_vdis_works);
	sd_cond_broadcast(&wait_vdis_cond);
	sd_mutex_unlock(&wait_vdis_lock);

	rb_destroy(&w->nroot, struct sd_node, rb);
	free(w);

	if (refcount_read(&nr_get_vdis_works) == 0 &&
	    sys->cinfo.flags & SD_CLUSTER_FLAG_USE_LOCK)
		/*
		 * Now this sheep process could construct its vdi state.
		 * It can collect other state e.g. vdi locking.
		 */
		collect_cinfo();

}

int inc_and_log_epoch(void)
{
	struct vnode_info *cur_vinfo = get_vnode_info();
	int ret;

	if (cur_vinfo) {
		/* update cluster info to the latest state */
		sys->cinfo.nr_nodes = cur_vinfo->nr_nodes;
		ret = nodes_to_buffer(&cur_vinfo->nroot, sys->cinfo.nodes,
				      sizeof(struct sd_node) * SD_MAX_NODES);
		put_vnode_info(cur_vinfo);
		if (ret < 0) {
			sd_warn("nodes buffer too small, missing %d bytes",
				-ret);
			return SD_RES_BUFFER_SMALL;
		}
	} else
		sys->cinfo.nr_nodes = 0;

	uatomic_inc(&sys->cinfo.epoch);

	return update_epoch_log(sys->cinfo.epoch, sys->cinfo.nodes,
				sys->cinfo.nr_nodes);
}

static struct vnode_info *alloc_old_vnode_info(void)
{
	struct rb_root old_root = RB_ROOT;
	struct vnode_info *old;

	/*
	 * If the previous cluster has failed node, (For example, 3 good nodes
	 * and 1 failed node), the 'nroot' will present 4 good nodes after
	 * shutdown and restart this 4 nodes cluster, this is incorrect.
	 * We should use old nodes information which is stored in epoch to
	 * rebuild old_vnode_info.
	 */
	for (int i = 0; i < sys->cinfo.nr_nodes; i++) {
		struct sd_node *new = xmalloc(sizeof(*new));
		*new = sys->cinfo.nodes[i];
		if (rb_insert(&old_root, new, rb, node_cmp))
			panic("node hash collision");
	}

	old = alloc_vnode_info(&old_root);
	rb_destroy(&old_root, struct sd_node, rb);
	return old;
}

/*
 * local_epoch is the latest epoch of this node before it joined the
 * cluster, or 0 if it didn't just join.
 */
static void setup_backend_store(const struct cluster_info *cinfo,
				uint32_t local_epoch)
{
	int ret;

	if (cinfo->default_store[0] == '\0')
		return;

	if (!sd_store) {
		sd_store = find_store_driver((char *)cinfo->default_store);
		if (!sd_store)
			panic("backend store %s not supported", cinfo->default_store);

		ret = sd_store->init();
		if (ret != SD_RES_SUCCESS)
			panic("failed to initialize store");
	}

	/*
	 * We need to purge the stale objects for sheep joining back
	 * after crash.  They are the objects of the last epoch this node
	 * was part of: recovery finds them in the stale directory by that
	 * epoch, when the object history leads it to this node.  The epoch
	 * log of the cluster's epoch, which reconcile_epoch_log() wrote,
	 * doesn't list this node.
	 */
	if (xlfind(&sys->this_node, cinfo->nodes, cinfo->nr_nodes,
		   node_cmp) == NULL) {
		if (!local_epoch || local_epoch > cinfo->epoch)
			local_epoch = get_latest_epoch();
		ret = sd_store->purge_obj(local_epoch);
		if (ret != SD_RES_SUCCESS)
			panic("can't remove stale objects");
	}
}

static void get_vdis(const struct rb_root *nroot, const struct sd_node *joined)
{
	struct get_vdis_work *w;

	w = xzalloc(sizeof(*w));
	w->joined = *joined;
	INIT_RB_ROOT(&w->nroot);
	rb_copy(nroot, struct sd_node, rb, &w->nroot, node_cmp);
	refcount_inc(&nr_get_vdis_works);

	w->work.fn = do_get_vdis;
	w->work.done = get_vdis_done;
	w->epoch = sys_epoch();
	queue_work(sys->block_wqueue, &w->work);
}

struct cinfo_collection_work {
	struct work work;

	int epoch;
	struct vnode_info *members;

	struct vdi_state result;
	uint32_t next_vid;

	bool skip;
	bool running;
};

static struct cinfo_collection_work *collect_work;

static int do_cinfo_collection_work(uint32_t epoch, uint32_t vid,
				    struct sd_node *n, struct vdi_state *result)
{
	struct sd_req hdr;
	int ret;

	sd_init_req(&hdr, SD_OP_VDI_STATE_CHECKPOINT_CTL);
	hdr.vdi_state_checkpoint.get = 1;
	hdr.vdi_state_checkpoint.tgt_epoch = epoch;
	hdr.vdi_state_checkpoint.vid = vid;
	hdr.data_length = sizeof(*result);

	ret = sheep_exec_req(&n->nid, &hdr, (char *)result);
	if (ret < 0)
		ret = SD_RES_NETWORK_ERROR;
	return ret;
}

/* how long to wait for the other nodes to prepare their checkpoints */
#define CINFO_COLLECTION_RETRY 30

static void cinfo_collection_work(struct work *work)
{
	struct cinfo_collection_work *w =
		container_of(work, struct cinfo_collection_work, work);
	struct sd_node *n;
	int ret, nr_nodes_no_chkpt, nr_nodes_not_ready;

	sd_debug("start collection of cinfo, epoch: %d, vid: %"PRIx32,
		 w->epoch, w->next_vid);

	sd_assert(w == collect_work);

	for (int i = 0; i < CINFO_COLLECTION_RETRY; i++) {
		nr_nodes_no_chkpt = 0;
		nr_nodes_not_ready = 0;

		rb_for_each_entry(n, &w->members->nroot, rb) {
			if (node_is_local(n))
				continue;

			ret = do_cinfo_collection_work(w->epoch, w->next_vid, n,
						       &w->result);
			if (ret == SD_RES_SUCCESS)
				return;
			else if (ret == SD_RES_NO_CHECKPOINT_ENTRY)
				nr_nodes_no_chkpt++;
			else if (ret == SD_RES_AGAIN)
				nr_nodes_not_ready++;
		}

		if (!nr_nodes_not_ready && nr_nodes_no_chkpt) {
			/*
			 * VDI is not part of a checkpoint on any node, so it
			 * was created after the checkpoints were taken.
			 * But a new VDI has no lock state to inherit, so
			 * there is nothing to collect.
			 */
			sd_info("no node has a checkpoint entry for VID: %"
				PRIx32 " at epoch %d, it was created after the"
				" checkpoint was taken", w->next_vid, w->epoch);
			w->skip = true;
			return;
		}

		/*
		 * The other nodes take their checkpoint when they see us join,
		 * which can happen after we asked them for it.  Give them a
		 * moment instead of taking the whole node down.
		 */
		sd_info("no node has a checkpoint of vdi state at epoch %d yet,"
			" retrying", w->epoch);
		sleep(1);
	}

	panic("getting a checkpoint of vdi state at epoch %d failed", w->epoch);
}

static main_fn void free_cinfo(struct cinfo_collection_work *w)
/* TODO: this should be done in worker */
{
	struct sd_node *n;
	struct sd_req hdr;
	int ret;

	sd_info("collecting cinfo done at epoch %d, freeing from remote nodes",
		w->epoch);

	rb_for_each_entry(n, &w->members->nroot, rb) {
		if (node_is_local(n))
			continue;

		sd_init_req(&hdr, SD_OP_VDI_STATE_CHECKPOINT_CTL);
		hdr.vdi_state_checkpoint.get = 0;
		hdr.vdi_state_checkpoint.tgt_epoch = w->epoch;

		ret = sheep_exec_req(&n->nid, &hdr, NULL);
		if (ret < 0) {
			sd_err("error executing VDI_STATE_CHECKPOINT: %s",
			       strerror(-ret));
		} else if (ret != SD_RES_SUCCESS) {
			sd_err("error at freeing a checkpoint of vdi state"
			       " at epoch %d", w->epoch);
		}
	}

	sd_info("freeing done");
}

static main_fn void cinfo_collection_done(struct work *work)
{
	struct cinfo_collection_work *w =
		container_of(work, struct cinfo_collection_work, work);
	uint32_t next_vid;
	struct vdi_state *vs = &w->result;

	sd_assert(w == collect_work);

	sd_debug("VID: %"PRIx32, vs->vid);
	sd_debug("nr_copies: %d", vs->nr_copies);
	sd_debug("snapshot: %d", vs->snapshot);
	sd_debug("copy_policy: %d", vs->copy_policy);
	sd_debug("block_size_shift: %"PRIu8, vs->block_size_shift);
	sd_debug("lock_state: %x", vs->lock_state);
	sd_debug("owner: %s",
		 addr_to_str(vs->lock_owner.addr, vs->lock_owner.port));

	if (!w->skip)
		apply_vdi_lock_state(vs);

	next_vid = find_next_bit(sys->vdi_inuse, SD_NR_VDIS, w->next_vid + 1);
	if (next_vid == SD_NR_VDIS) {
		sd_info("collecting checkpoint of epoch %d completed",
			w->epoch);

		free_cinfo(w);

		put_vnode_info(w->members);
		free(w);
		collect_work = NULL;

		play_logged_vdi_ops();

		sd_debug("cluster info collection finished");
		sys->node_status = SD_NODE_STATUS_OK;

		return;
	}

	w->next_vid = next_vid;
	queue_work(sys->block_wqueue, &collect_work->work);
}

static main_fn void collect_cinfo(void)
{
	if (!collect_work)
		return;

	/*
	 * Every join makes us fetch the VDI list again, so we can end up here
	 * while our own collection is still running.  Restarting it would
	 * requeue a work which is already queued and free the checkpoints of
	 * the other nodes twice.
	 */
	if (collect_work->running) {
		sd_debug("cluster info collection for epoch %d is already"
			 " running", collect_work->epoch);
		return;
	}

	sd_debug("start cluster info collection for epoch %d",
		 collect_work->epoch);

	collect_work->next_vid = find_next_bit(sys->vdi_inuse, SD_NR_VDIS, 1);
	if (collect_work->next_vid == SD_NR_VDIS) {
		sd_debug("no VDIs are created yet");

		free_cinfo(collect_work);
		put_vnode_info(collect_work->members);
		free(collect_work);
		collect_work = NULL;
		sys->node_status = SD_NODE_STATUS_OK;

		return;
	}

	sd_debug("initial vid: %"PRIx32, collect_work->next_vid);

	collect_work->running = true;
	collect_work->work.fn = cinfo_collection_work;
	collect_work->work.done = cinfo_collection_done;
	queue_work(sys->block_wqueue, &collect_work->work);
}

void wait_get_vdis_done(void)
{
	sd_debug("waiting for vdi list");

	sd_mutex_lock(&wait_vdis_lock);
	while (refcount_read(&nr_get_vdis_works) > 0)
		sd_cond_wait(&wait_vdis_cond, &wait_vdis_lock);
	sd_mutex_unlock(&wait_vdis_lock);

	sd_debug("vdi list ready");
}

static bool membership_changed(const struct cluster_info *cinfo,
			  const struct rb_root *nroot,
			  size_t nr_nodes)
{
	const struct sd_node *key, *n;
	int i, ret;

	if (nr_nodes != cinfo->nr_nodes)
		return true;

	if (!is_cluster_diskmode(cinfo))
		return false;

	for (i = 0; i < cinfo->nr_nodes; i++) {
		key = cinfo->nodes + i;
		n = rb_search(nroot, key, rb, node_cmp);
		if (!n)
			continue;
		ret = memcmp(n->disks, key->disks,
			     sizeof(struct disk_info) * DISK_MAX);
		if (ret)
			return true;
	}
	return false;
}

static void update_cluster_info(const struct cluster_info *cinfo,
				const struct sd_node *joined,
				const struct rb_root *nroot,
				size_t nr_nodes, uint32_t local_epoch)
{
	struct vnode_info *old_vnode_info;

	sd_debug("status = %s, epoch = %d",
		 sd_status_to_string(cinfo->status), cinfo->epoch);

	if (!sys->gateway_only)
		setup_backend_store(cinfo, local_epoch);

	/*
	 * The reference count of old_vnode_info is decremented at the last
	 * of this function in order to release old_vnode_info.
	 */
	old_vnode_info = set_vnode_info(alloc_vnode_info(nroot));

	if (node_is_local(joined)) {
		sockfd_cache_add_group(nroot);

		/*
		 * Only collect the vdi state where the other members take
		 * checkpoints of it (see below), and where get_vdis_done()
		 * starts the collection: the cluster uses locking.  Without
		 * it, there is no lock state to collect, and the node would
		 * stay in SD_NODE_STATUS_COLLECTING_CINFO for good.
		 */
		if (sys->cinfo.flags & SD_CLUSTER_FLAG_USE_LOCK &&
		    0 < cinfo->epoch && cinfo->status == SD_STATUS_OK) {
			struct vnode_info *members = grab_vnode_info(
				main_vnode_info());

			if (members->nr_nodes == 1) {
				sd_debug("Currently, there are no other"
					 " members. I don't have to collect"
					 "CINFO from others");
				put_vnode_info(members);
			} else {
				collect_work = xzalloc(sizeof(*collect_work));
				collect_work->epoch = cinfo->epoch - 1;
				collect_work->members = members;
			}
		}
	} else {
		if (sys->cinfo.flags & SD_CLUSTER_FLAG_USE_LOCK &&
		    0 < cinfo->epoch && cinfo->status == SD_STATUS_OK)
			create_vdi_state_checkpoint(cinfo->epoch - 1);
	}

	sockfd_cache_add(&joined->nid);

	get_vdis(nroot, joined);

	if (cinfo->status == SD_STATUS_OK) {
		if (!is_cluster_formatted())
			/* initialize config file */
			set_cluster_config(&sys->cinfo);

		if (membership_changed(cinfo, nroot, nr_nodes)) {
			int ret;
			if (old_vnode_info)
				put_vnode_info(old_vnode_info);

			old_vnode_info = alloc_old_vnode_info();
			ret = inc_and_log_epoch();
			if (ret != 0)
				panic("cannot log current epoch %d",
				      sys->cinfo.epoch);

			start_recovery(main_vnode_info(),
				       old_vnode_info, true, false);
		} else if (!was_cluster_shutdowned() || wildcard_recovery) {
			start_recovery(main_vnode_info(),
				       main_vnode_info(),
				       false, wildcard_recovery);

			/*
			 * wildcard recovery is invoked only at first time of
			 * sheep process launch
			 */
			wildcard_recovery = false;
		}
		set_cluster_shutdown(false);
	}

	put_vnode_info(old_vnode_info);
#ifdef HAVE_NVMET
	nvmet_notify_node_change(joined, true);
#endif
}

/*
 * Pass on a notification message from the cluster driver.
 *
 * Must run in the main thread as it accesses unlocked state like
 * sys->pending_list.
 */
main_fn void sd_notify_handler(const struct sd_node *sender, void *data,
			       size_t data_len)
{
	struct vdi_op_message *msg = data;
	const struct sd_op_template *op =
		msg ? get_sd_op(msg->req.opcode) : NULL;
	int ret = msg? msg->rsp.result : 0;
	struct request *req = NULL;
	struct list_head *l;

	sd_debug("op %s, size: %zu, from: %s", op_name(op), data_len,
		 node_to_str(sender));

	if (!op)
		return;
	if (node_is_local(sender)) {
		if (has_process_work(op))
			l = main_thread_get(pending_block_list);
		else
			l = main_thread_get(pending_notify_list);
		if (!list_empty(l)) {
			req = list_first_entry(l, struct request,
					       pending_list);
			list_del(&req->pending_list);
		}
	}

	if (ret == SD_RES_SUCCESS && has_process_main(op))
		ret = do_process_main(op, &msg->req, &msg->rsp, msg->data,
				      sender);

	if (req) {
		msg->rsp.result = ret;
		if (has_process_main(req->op) &&
		    !(req->rq.flags & SD_FLAG_CMD_WRITE))
			memcpy(req->data, msg->data, msg->rsp.data_length);
		memcpy(&req->rp, &msg->rsp, sizeof(req->rp));

		put_request(req);
	}

	if (has_process_work(op))
		cluster_op_running = false;
}

/*
 * Accept the joining node and pass the cluster info to it.
 *
 * Note that 'nodes' doesn't contain 'joining'.
 *
 * Return true if the joining node is accepted.  At least one nodes in the
 * cluster must call this function and succeed in accept of the joining node.
 */
main_fn bool sd_join_handler(const struct sd_node *joining,
			     const struct rb_root *nroot, size_t nr_nodes,
			     void *opaque)
{
	struct cluster_info *cinfo = opaque;
	enum sd_status status;

	/*
	 * If nr_nodes is 0, the joining node is the first member of the cluster
	 * and joins sheepdog successfully without any check.  If nr_nodes is
	 * not 0, the joining node has to wait for another node to accept it.
	 */
	if (nr_nodes > 0 && node_is_local(joining)) {
		sd_debug("wait for another node to accept this node");
		return false;
	}

	status = sys_get_status();
	sd_debug("check %s, status %s", node_to_str(joining),
		 sd_status_to_string(status));

	if (status == SD_STATUS_WAIT)
		status = cluster_wait_check(joining, nroot, nr_nodes, cinfo);
	else
		status = sys_get_status();

	cluster_info_copy(cinfo, &sys->cinfo);
	cinfo->status = status;
	cinfo->proto_ver = SD_SHEEP_PROTO_VER;

	sd_debug("%s: cluster_status = %s",
		 addr_to_str(joining->nid.addr, joining->nid.port),
		 sd_status_to_string(cinfo->status));

	return true;
}

int send_join_request(void)
{
	struct sd_node *n = &sys->this_node;

	sd_info("%s going to join the cluster", node_to_str(n));
	return sys->cdrv->join(n, &sys->cinfo, sizeof(sys->cinfo));
}

/*
 * Finish the request at the head of a pending list by calling
 * sd_notify_handler() for it, which takes the head of the list.
 */
static void finish_pending_request(struct request *req)
{
	struct vdi_op_message *msg;
	size_t size;

	msg = prepare_cluster_msg(req, &size);
	sd_notify_handler(&sys->this_node, msg, size);
	free(msg);
}

static main_fn void requeue_cluster_request(void)
{
	struct list_head *l = main_thread_get(pending_notify_list);
	struct request *req, *n;
	LIST_HEAD(requeue);
	int nr = 0;

	/*
	 * ->notify() was called and succeeded but after that this node
	 * session-timeouted and sd_notify_handler wasn't called from notify
	 * event handler in cluster driver. We manually call sd_notify_handler
	 * to finish the requests.
	 *
	 * sd_notify_handler() takes the request off the list, so we can't
	 * walk it, and it might queue new requests, which are none of ours:
	 * only finish the ones pending now.
	 */
	list_for_each_entry(req, l, pending_list)
		nr++;
	while (nr-- > 0 && !list_empty(l)) {
		req = list_first_entry(l, struct request, pending_list);
		sd_debug("finish pending notify request, op: %s",
			 op_name(req->op));
		finish_pending_request(req);
	}

	l = main_thread_get(pending_block_list);
again:
	list_for_each_entry_safe(req, n, l, pending_list) {
		switch (req->status) {
		case REQUEST_INIT:
			/*
			 * This request has never been executed, re-queue it
			 * once we are done with the list: re-queueing adds it
			 * to the list again, still in REQUEST_INIT.
			 */
			sd_debug("requeue a block request, op: %s",
				 op_name(req->op));
			list_move_tail(&req->pending_list, &requeue);
			break;
		case REQUEST_QUEUED:
			/*
			 * This request is being handled by the 'block' thread
			 * and ->unblock() isn't called yet. We can't call
			 * ->unblock thereafter because other sheep has
			 * unblocked themselves due to cluster driver session
			 * timeout. Mark it as dropped to stop cluster_op_done()
			 * from calling ->unblock.
			 */
			sd_debug("drop pending block request, op: %s",
				 op_name(req->op));
			req->status = REQUEST_DROPPED;
			break;
		case REQUEST_DONE:
			/*
			 * ->unblock() was called and succeeded but after that
			 * this node session-timeouted and sd_notify_handler
			 * wasn't called from unblock event handler in cluster
			 * driver. We manually call sd_notify_handler to finish
			 * the request; it takes the head of the list, so move
			 * the request there, and start over as the list
			 * changed beneath us.
			 */
			sd_debug("finish pending block request, op: %s",
				 op_name(req->op));
			list_move(&req->pending_list, l);
			finish_pending_request(req);
			goto again;
		default:
			break;
		}
	}

	list_for_each_entry_safe(req, n, &requeue, pending_list) {
		list_del(&req->pending_list);
		queue_cluster_request(req);
	}
}

main_fn int sd_reconnect_handler(void)
{
	sys_set_status(SD_STATUS_WAIT);
	if (sys->cdrv->init(sys->cdrv_option) != 0)
		return -1;
	if (send_join_request() != 0)
		return -1;
	requeue_cluster_request();
	return 0;
}

static bool cluster_join_check(const struct cluster_info *cinfo)
{
	if (cinfo->proto_ver != SD_SHEEP_PROTO_VER) {
		sd_err("invalid protocol version: %d, %d", cinfo->proto_ver,
		       SD_SHEEP_PROTO_VER);
		return false;
	}

	if (!cluster_ctime_check(cinfo))
		return false;

	if (cinfo->ctime > 0 && sys->this_node.nr_vnodes != 0) {
		if (!is_cluster_autovnodes(&sys->cinfo)
			&& is_cluster_autovnodes(cinfo)) {
			sd_err("failed to join for vnodes strategy unmatch. "
				" cluster:fixed, joined:auto");
			return false;
		} else if (is_cluster_autovnodes(&sys->cinfo)
			&& !is_cluster_autovnodes(cinfo)) {
			sd_err("failed to join for vnodes strategy unmatch. "
				" cluster:auto, joined:fixed");
			return false;
		}
	}

	/*
	 * Sheepdog's recovery code assumes every node have the same epoch
	 * history. But we don't check epoch history of joining node because:
	 * 1. inconsistent epoch history only happens in the network partition
	 *    case for the corosync driver, but corosync driver will panic for
	 *    such case to prevent epoch inconsistency.
	 * 2. checking epoch history with joining node is too expensive and is
	 *    unneeded for zookeeper driver.
	 *
	 * That said, we don't check epoch history at all.
	 */

	return true;
}

static bool epoch_nodes_equal(const struct sd_node *a, int nr_a,
			      const struct sd_node *b, int nr_b)
{
	if (nr_a != nr_b)
		return false;
	for (int i = 0; i < nr_a; i++)
		if (node_cmp(&a[i], &b[i]))
			return false;
	return true;
}

struct epoch_verify_work {
	struct work work;
	uint32_t epoch;
	struct vnode_info *members;
};

/*
 * Walk the local epoch log backwards from w->epoch, replacing every epoch
 * which differs from the one of the other cluster members, until we find
 * one which matches; the epoch logs of all nodes share a common history,
 * so everything before that is consistent.
 */
static void epoch_verify_work(struct work *work)
{
	struct epoch_verify_work *w =
		container_of(work, struct epoch_verify_work, work);
	int len = sizeof(struct sd_node) * SD_MAX_NODES;
	struct sd_node *local = xmalloc(len), *remote = xmalloc(len);
	uint32_t epoch;

	for (epoch = w->epoch; epoch > 0; epoch--) {
		int nr_local = 0, nr_remote = 0, ret;
		bool equal;

		/* Missing epochs are fetched from the other nodes on demand */
		if (epoch_log_read(epoch, local, len, &nr_local) !=
		    SD_RES_SUCCESS)
			continue;

		sd_mutex_lock(&epoch_log_remote_lock);
		ret = do_epoch_log_read_remote(epoch, remote, len, &nr_remote,
					       NULL, w->members);
		equal = (ret == SD_RES_SUCCESS) &&
			epoch_nodes_equal(local, nr_local, remote, nr_remote);
		if (ret == SD_RES_SUCCESS && !equal) {
			sd_warn("epoch %" PRIu32 " differs from the cluster's,"
				" replacing it", epoch);
			update_epoch_log(epoch, remote, nr_remote);
		}
		sd_mutex_unlock(&epoch_log_remote_lock);

		if (ret != SD_RES_SUCCESS) {
			sd_warn("cannot verify epoch %" PRIu32 ", %s", epoch,
				sd_strerror(ret));
			break;
		}
		if (equal) {
			sd_debug("epoch log consistent up to epoch %" PRIu32,
				 epoch);
			break;
		}
	}
	free(local);
	free(remote);
}

static void epoch_verify_done(struct work *work)
{
	struct epoch_verify_work *w =
		container_of(work, struct epoch_verify_work, work);

	put_vnode_info(w->members);
	free(w);
}

/*
 * Sheepdog assumes that all nodes share the same epoch history, but a node
 * might have logged epochs which the rest of the cluster never saw; eg when
 * all nodes are stopped, each node logs the departure of the nodes stopped
 * before it, and the cluster might be restarted from a lower epoch than
 * this node's latest one.  If this node then joins the running cluster
 * those epochs (or epochs with the same number, but different members)
 * would remain in its epoch log.
 *
 * So when joining a running cluster drop all local epochs past the
 * cluster's one, and make sure that our copy of the cluster's epoch is
 * correct.  Earlier epochs cannot be checked without asking the other
 * nodes, which we can't do from the main thread; return the epoch from
 * which epoch_verify_work() needs to check them, or 0 if there is nothing
 * to check.
 */
static uint32_t reconcile_epoch_log(const struct cluster_info *cinfo)
{
	uint32_t epoch = cinfo->epoch, latest, e;
	int len = sizeof(struct sd_node) * SD_MAX_NODES;
	struct sd_node *nodes;
	bool diverged = false;
	int nr_nodes = 0;

	if (cinfo->status != SD_STATUS_OK || epoch == 0)
		return 0;

	latest = get_latest_epoch();
	for (e = epoch + 1; e <= latest; e++) {
		sd_warn("removing epoch %" PRIu32 ", the cluster is at epoch %"
			PRIu32, e, epoch);
		remove_epoch_log(e);
		diverged = true;
	}

	nodes = xmalloc(len);
	if (epoch_log_read(epoch, nodes, len, &nr_nodes) != SD_RES_SUCCESS) {
		update_epoch_log(epoch, (struct sd_node *)cinfo->nodes,
				 cinfo->nr_nodes);
	} else if (!epoch_nodes_equal(nodes, nr_nodes, cinfo->nodes,
				      cinfo->nr_nodes)) {
		sd_warn("epoch %" PRIu32 " differs from the cluster's,"
			" replacing it", epoch);
		update_epoch_log(epoch, (struct sd_node *)cinfo->nodes,
				 cinfo->nr_nodes);
		diverged = true;
	}
	free(nodes);

	/*
	 * If our epoch log matched the cluster's latest epoch, the earlier
	 * ones match, too.  Otherwise our last epochs might have diverged
	 * from the cluster's before.
	 */
	if (!diverged && latest >= epoch)
		return 0;
	return min(latest, epoch - 1);
}

static void queue_epoch_verify_work(uint32_t epoch)
{
	struct epoch_verify_work *w;
	struct vnode_info *members;

	if (epoch == 0)
		return;
	members = get_vnode_info();
	if (!members)
		return;
	if (members->nr_nodes <= 1) {
		put_vnode_info(members);
		return;
	}
	w = xzalloc(sizeof(*w));
	w->epoch = epoch;
	w->members = members;
	w->work.fn = epoch_verify_work;
	w->work.done = epoch_verify_done;
	queue_work(sys->block_wqueue, &w->work);
}

main_fn void sd_accept_handler(const struct sd_node *joined,
			       const struct rb_root *nroot, size_t nr_nodes,
			       const void *opaque)
{
	const struct cluster_info *cinfo = opaque;
	uint32_t verify_epoch = 0, local_epoch = 0;
	struct sd_node *n;
	uint16_t flags;

	if (node_is_local(joined) && sys->gateway_only
		&& sys->cinfo.ctime <= 0)
		flags = cinfo->flags & SD_CLUSTER_FLAG_AUTO_VNODES;
	else
		flags = sys->cinfo.flags & SD_CLUSTER_FLAG_AUTO_VNODES;

	if (node_is_local(joined) && !cluster_join_check(cinfo)) {
		sd_err("failed to join Sheepdog");
		leave_cluster();
		sys_set_status(SD_STATUS_KILLED);
		return;
	}

	cluster_info_copy(&sys->cinfo, cinfo);

	sys->cinfo.flags &= ~SD_CLUSTER_FLAG_AUTO_VNODES;
	sys->cinfo.flags |= flags;

	sd_debug("join %s", node_to_str(joined));
	rb_for_each_entry(n, nroot, rb) {
		sd_debug("%s", node_to_str(n));
	}

	if (sys_get_status() == SD_STATUS_SHUTDOWN)
		return;

	if (node_is_local(joined) && !sys->gateway_only) {
		/* before reconcile_epoch_log() adds the cluster's epoch */
		local_epoch = get_latest_epoch();
		verify_epoch = reconcile_epoch_log(cinfo);
	}

	update_cluster_info(cinfo, joined, nroot, nr_nodes, local_epoch);

	if (node_is_local(joined)) {
		queue_epoch_verify_work(verify_epoch);

 		/* this output is used for testing */
 		sd_debug("join Sheepdog cluster");

		if (collect_work) {
			sd_debug("status is SD_NODE_STATUS_COLLECTING_CINFO");
			sys->node_status = SD_NODE_STATUS_COLLECTING_CINFO;
		} else {
			sd_debug("status is SD_NODE_STATUS_OK");
			sys->node_status = SD_NODE_STATUS_OK;
		}
	}
}

static bool is_gateway_only_cluster(const struct rb_root *nroot)
{
	struct sd_node *n;

	rb_for_each_entry(n, nroot, rb) {
		if (n->space)
			return false;
	}

	return true;
}

main_fn void sd_leave_handler(const struct sd_node *left,
			      const struct rb_root *nroot, size_t nr_nodes)
{
	struct vnode_info *old_vnode_info;
	struct sd_node *n;
	int ret;

	sd_debug("leave %s", node_to_str(left));
	rb_for_each_entry(n, nroot, rb) {
		sd_debug("%s", node_to_str(n));
	}

	if (sys_get_status() == SD_STATUS_SHUTDOWN)
		return;

	if (node_is_local(left))
		/* Mark leave node as gateway only node */
		sys->this_node.nr_vnodes = 0;

	old_vnode_info = set_vnode_info(alloc_vnode_info(nroot));
	if (sys_get_status() == SD_STATUS_OK) {
		if (is_gateway_only_cluster(nroot)) {
			sd_info("only gateway nodes are remaining, exiting");
			return;
		}

		ret = inc_and_log_epoch();
		if (ret != 0)
			panic("cannot log current epoch %d", sys->cinfo.epoch);
		start_recovery(main_vnode_info(),
			       old_vnode_info, true, false);
	}

	put_vnode_info(old_vnode_info);

	sockfd_cache_del_node(&left->nid);

	remove_node_from_participants(&left->nid);
	vdi_release_acl_busy(&left->nid);
#ifdef HAVE_NVMET
	nvmet_notify_node_change(left, false);
#endif
}

/*
 * Lease based fencing.
 *
 * A cluster driver which keeps the membership of this node alive with a
 * lease (etcd) removes the node from the cluster once that lease has
 * expired. A node which has been stalled -- or cut off from the lease
 * server -- for that long only learns about it when it gets to talk to
 * the lease server again, and would happily answer I/O from its own,
 * by now possibly stale, objects in the meantime. Writes going to peers
 * are refused by them for the old epoch, but reads served from local
 * objects are not.
 *
 * So the driver tells us whenever the lease has been renewed: 'start' is
 * the monotonic time the renewal was *sent*, so the lease server cannot
 * have started the new term earlier, and 'ttl' (in seconds) is the term.
 * Until that term is over (minus a margin for clock rate differences)
 * the node is guaranteed to be a member; afterwards sys_lease_expired()
 * returns true and peer and gateway I/O is refused with SD_RES_KILLED
 * (see queue_request() and fence_request()), until the lease is renewed
 * again -- or the driver finds it has really expired and kills the node.
 *
 * A deadline of 0 means no lease, ie the driver doesn't use one.
 */
static uint64_t lease_deadline;
static int lease_fenced;
static unsigned int lease_ttl;

void sys_lease_renewed(uint64_t start, unsigned int ttl)
{
	uint64_t term = (uint64_t)ttl * 1000000000ULL;
	uint64_t margin = MAX(term / 10, 500000000ULL);

	if (term <= margin)
		return;
	__atomic_store_n(&lease_deadline, start + term - margin,
			 __ATOMIC_RELEASE);
	uatomic_set(&lease_ttl, ttl);
	if (uatomic_xchg(&lease_fenced, 0))
		sd_notice("lease renewed, serving I/O again");
}

/*
 * The term of the lease in seconds, 0 without one: a node cut off from the
 * lease server refuses I/O at the latest that long after it last could talk
 * to it, see the NVMe CQT (nvmet_cqt()).
 */
unsigned int sys_lease_ttl(void)
{
	return uatomic_read(&lease_ttl);
}

bool sys_lease_expired(void)
{
	uint64_t deadline = __atomic_load_n(&lease_deadline, __ATOMIC_ACQUIRE);

	if (!deadline || clock_get_monotonic() < deadline)
		return false;
	if (!uatomic_xchg(&lease_fenced, 1))
		sd_err("lease not renewed in time, this node may have been "
		       "removed from the cluster, refusing I/O");
	return true;
}

main_fn void sd_kill_handler(const struct sd_node *killed)
{
	sd_debug("kill %s", node_to_str(killed));
	sys_set_status(SD_STATUS_KILLED);
	unregister_listening_fds();
}

static void update_node_info(struct sd_node *node)
{
	struct vnode_info *cur_vinfo = get_vnode_info();
	struct sd_node *n = rb_search(&cur_vinfo->nroot, node, rb, node_cmp);

	if (unlikely(!n))
		panic("can't find %s", node_to_str(node));
	n->space = node->space;

	if (!is_cluster_autovnodes(&sys->cinfo))
		n->nr_vnodes = node->nr_vnodes;

	if (is_cluster_diskmode(&sys->cinfo)) {
		memset(n->disks, 0, sizeof(struct disk_info) * DISK_MAX);
		for (int i = 0; i < DISK_MAX; i++)
			if (node->disks[i].disk_id)
				n->disks[i] = node->disks[i];
	}
	put_vnode_info(cur_vinfo);
}

static void kick_node_recover(void)
{
	struct vnode_info *old = main_vnode_info();
	int ret;

	old = set_vnode_info(alloc_vnode_info(&old->nroot));
	ret = inc_and_log_epoch();
	if (ret != 0)
		panic("cannot log current epoch %d", sys->cinfo.epoch);
	start_recovery(main_vnode_info(), old, true, false);
	put_vnode_info(old);
}

main_fn void sd_update_node_handler(struct sd_node *node)
{
	update_node_info(node);
	kick_node_recover();
}

int create_cluster(int port, int64_t zone, int nr_vnodes,
		   bool explicit_addr)
{
	int nr_nodes = 0, ret, i, vnodes = 0;

	if (!sys->cdrv) {
		sys->cdrv = find_cdrv(DEFAULT_CLUSTER_DRIVER);
		sd_debug("use %s cluster driver as default",
			 DEFAULT_CLUSTER_DRIVER);
	}

	ret = sys->cdrv->init(sys->cdrv_option);
	if (ret < 0)
		return -1;

	if (!explicit_addr) {
		ret = sys->cdrv->get_local_addr(sys->this_node.nid.addr);

		if (ret < 0)
			return -1;
	}

	sys->this_node.nid.port = port;
	if (!sys->this_node.nid.type)
		sys->this_node.nid.type = IO_TRANSPORT_TYPE_TCP;
	sys->this_node.nr_vnodes = nr_vnodes;
	if (zone == -1) {
		/* use last 4 bytes as zone id */
		uint8_t *b = sys->this_node.nid.addr + 12;
		sys->this_node.zone = b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24;
	} else
		sys->this_node.zone = zone;
	sd_debug("zone id = %u", sys->this_node.zone);

	sys->this_node.space = sys->disk_space;

	update_node_disks();

	sys->cinfo.epoch = get_latest_epoch();
	if (sys->cinfo.epoch) {
		ret = epoch_log_read(sys->cinfo.epoch, sys->cinfo.nodes,
			sizeof(sys->cinfo.nodes), &nr_nodes);
		if (ret != SD_RES_SUCCESS)
			return -1;
		sys->cinfo.nr_nodes = nr_nodes;
	}

	if (!is_cluster_autovnodes(&sys->cinfo)) {
		for (i = 0; i < nr_nodes; i++) {
			if (!node_id_cmp(&sys->this_node.nid,
					 &sys->cinfo.nodes[i].nid)) {
				vnodes = sys->cinfo.nodes[i].nr_vnodes;
				break;
			}
		}
		if (sys->cinfo.epoch != 0 && sys->this_node.nr_vnodes != vnodes
			&& !sys->gateway_only) {
			sd_err("mismatch specified vnodes is compared with the previous. "
				"previous vnodes:%d", vnodes);
			return -1;
		}
	}

	sys_set_status(SD_STATUS_WAIT);

	main_thread_set(pending_block_list,
			  xzalloc(sizeof(struct list_head)));
	INIT_LIST_HEAD(main_thread_get(pending_block_list));
	main_thread_set(pending_notify_list,
			  xzalloc(sizeof(struct list_head)));
	INIT_LIST_HEAD(main_thread_get(pending_notify_list));

	INIT_LIST_HEAD(&sys->local_req_queue);
	INIT_LIST_HEAD(&sys->req_wait_queue);

	return 0;
}

/*
 * We will call this function for two reason:
 * 1) make this node working as a gateway, or
 * 2) the program is going to shutdown itself.
 */
int leave_cluster(void)
{
	static bool left;

	if (left)
		return 0;

	left = true;
	return sys->cdrv->leave();
}
