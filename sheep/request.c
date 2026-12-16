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

#include <netinet/tcp.h>

#include "sheep_priv.h"

#ifdef HAVE_SYSTEMD
#include <systemd/sd-daemon.h>
#endif

#ifdef HAVE_RDMA
#include "rdma.h"
#endif

#define TRACEPOINT_DEFINE
#include "request_tp.h"

/* number of retries served at full speed before we start backing off */
#define REQUEST_RETRY_FAST	4
/* cap of the exponential backoff, in milliseconds */
#define REQUEST_RETRY_MAX_DELAY	1000
/*
 * Once backed off to the 1s steady state, a request stuck retrying forever
 * (e.g. a peer permanently desynced on cluster epoch) would otherwise retry
 * silently at sd_debug; warn roughly once every this many attempts instead.
 */
#define REQUEST_RETRY_WARN_COUNT 30

static void del_requeue_request(struct request *req)
{
	list_del(&req->request_list);
	requeue_request(req, 0);
}

static bool is_access_local(struct request *req, uint64_t oid)
{
	const struct sd_vnode *obj_vnodes[SD_MAX_COPIES];
	int nr_copies;
	int i;

	nr_copies = get_req_copy_number(req);
	oid_to_vnodes(oid, &req->vinfo->vroot, nr_copies, obj_vnodes);
	for (i = 0; i < nr_copies; i++) {
		if (!obj_vnodes[i])
			continue;
		if (vnode_is_local(obj_vnodes[i]))
			return true;
	}

	return false;
}

static void io_op_done(struct work *work)
{
	struct request *req = container_of(work, struct request, work);

	switch (req->rp.result) {
	case SD_RES_EIO:
		req->rp.result = SD_RES_NETWORK_ERROR;

		sd_err("leaving sheepdog cluster");
		leave_cluster();
		break;
	case SD_RES_SUCCESS:
	case SD_RES_NETWORK_ERROR:
	case SD_RES_NO_OBJ:
		break;
	default:
		sd_debug("unhandled error %s", sd_strerror(req->rp.result));
		break;
	}

	put_request(req);
	return;
}

/*
 * There are 4 cases that a request needs to sleep on wait queues for requeue:
 *
 *	1. Epoch of request sender is older than system epoch of receiver
 *	   In this case, we response the sender with SD_RES_OLD_NODE_VER to
 *	   sender so sender would put the request into its own wait queue to
 *	   wait its system epoch get lifted and resend the request.
 *
 *      2. Epoch of request sender is newer than system epoch of receiver
 *         In this case, we put the request into wait queue of receiver, to wait
 *         system epoch of receiver to get lifted, then retry this request on
 *         its own.
 *
 *      3. Object requested doesn't exist and recovery work is at RW_INIT state
 *         In this case, we check whether the requested object exists, if so,
 *         go process the request directly, if not put the request into wait
 *         queue of the receiver to wait for the finish of this oid recovery.
 *
 *      4. Object requested doesn't exist and is being recovered
 *         In this case, we put the request into wait queue of receiver and when
 *         we recover an object we try to wake up the request on this oid.
 */
static inline void sleep_on_wait_queue(struct request *req)
{
	sd_mutex_lock(&sys->req_wait_lock);
	list_add_tail(&req->request_list, &sys->req_wait_queue);
	sd_mutex_unlock(&sys->req_wait_lock);
}

static void gateway_op_done(struct work *work)
{
	struct request *req = container_of(work, struct request, work);
	struct sd_req *hdr = &req->rq;

	switch (req->rp.result) {
	case SD_RES_OLD_NODE_VER:
		if (req->rp.epoch > sys->cinfo.epoch) {
			/*
			 * Gateway of this node is expected to process this
			 * request later when epoch is lifted.
			 */
			sleep_on_wait_queue(req);
			return;
		}
		/* FALL THROUGH */
	case SD_RES_NEW_NODE_VER:
	case SD_RES_NETWORK_ERROR:
	case SD_RES_WAIT_FOR_JOIN:
	case SD_RES_WAIT_FOR_FORMAT:
	case SD_RES_KILLED:
		sd_debug("retrying failed I/O request op %s result %x epoch %"
			 PRIu32 ", sys epoch %" PRIu32, op_name(req->op),
			 req->rp.result, req->rq.epoch, sys->cinfo.epoch);
		goto retry;
	case SD_RES_EIO:
		if (is_access_local(req, hdr->obj.oid)) {
			sd_err("leaving sheepdog cluster");
			leave_cluster();
			goto retry;
		}
		break;
	case SD_RES_SUCCESS:
	case SD_RES_NO_OBJ:
		break;
	default:
		sd_debug("unhandled error %s", sd_strerror(req->rp.result));
		break;
	}

	put_request(req);
	return;
retry:
	requeue_request(req, REQUEST_RETRY_MAX_DELAY);
}

static void local_op_done(struct work *work)
{
	struct request *req = container_of(work, struct request, work);

	if (has_process_main(req->op)) {
		req->rp.result = do_process_main(req->op, &req->rq,
						 &req->rp, req->data,
						 &sys->this_node);
	}

	put_request(req);
}

static int check_request_epoch(struct request *req)
{
	if (before(req->rq.epoch, sys->cinfo.epoch)) {
		sd_warn("old node version %u, %u (%s)", sys->cinfo.epoch,
			req->rq.epoch, op_name(req->op));
		/* Ask for sleeping req on requester's wait queue */
		req->rp.result = SD_RES_OLD_NODE_VER;
		req->rp.epoch = sys->cinfo.epoch;
		put_request(req);
		return -1;
	} else if (after(req->rq.epoch, sys->cinfo.epoch)) {
		sd_warn("new node version %u, %u (%s)", sys->cinfo.epoch,
			req->rq.epoch, op_name(req->op));
		/* Wait for local epoch to be lifted */
		req->rp.result = SD_RES_NEW_NODE_VER;
		sleep_on_wait_queue(req);
		return -1;
	}

	return 0;
}

static bool request_in_recovery(struct request *req)
{

	/*
	 * For CREATE request, we simply service it.  CREATE operations are
	 * atomic, so it cannot happen for recover process to overwrite the
	 * created objects with the older data.
	 */
	if (req->rq.opcode == SD_OP_CREATE_AND_WRITE_PEER ||
	    req->rq.opcode == SD_OP_CREATE_AND_WRITE_OBJ)
		return false;

	if (req->rq.flags & SD_FLAG_CMD_RECOVERY)
		/*
		 * Recovery requests must not be linked to wait queue to avoid a
		 * dead lock.  Here is an example scenario.
		 *  1. Node A sends a recovery request to node B.
		 *  2. Node B links the request to the wait queue.
		 *  3. Node B sends a recovery request to node A to recover the
		 *     object.
		 *  4. Node A links the request to the wait queue, and the
		 *     object cannot be recovered on either A or B (dead lock).
		 */
		return false;

	if (oid_in_recovery(req->local_oid)) {
		sd_debug("%016"PRIx64" wait on oid", req->local_oid);
		sleep_on_wait_queue(req);
		return true;
	}
	return false;
}

/* Wakeup requests because of epoch mismatch */
void wakeup_requests_on_epoch(void)
{
	struct request *req, *tmp;
	LIST_HEAD(pending_list);

	sd_mutex_lock(&sys->req_wait_lock);
	list_splice_init(&sys->req_wait_queue, &pending_list);
	sd_mutex_unlock(&sys->req_wait_lock);

	list_for_each_entry_safe(req, tmp, &pending_list, request_list) {
		switch (req->rp.result) {
		case SD_RES_OLD_NODE_VER:
			/*
			 * Gateway retries to send the request when
			 * its epoch changes.
			 */
			sd_assert(is_gateway_op(req->op));
			sd_debug("gateway %016"PRIx64, req->rq.obj.oid);
			req->rq.epoch = sys->cinfo.epoch;
			/* the epoch moved, this is progress: retry eagerly */
			req->retry_count = 0;
			del_requeue_request(req);
			break;
		case SD_RES_NEW_NODE_VER:
			/*
			 * Peer retries the request locally when its epoch
			 * changes.
			 */
			sd_assert(!is_gateway_op(req->op));
			sd_debug("peer %016"PRIx64, req->rq.obj.oid);
			del_requeue_request(req);
			break;
		default:
			break;
		}
	}

	sd_mutex_lock(&sys->req_wait_lock);
	list_splice_init(&pending_list, &sys->req_wait_queue);
	sd_mutex_unlock(&sys->req_wait_lock);
}

/* Wakeup the requests on the oid that was previously being recovered */
void wakeup_requests_on_oid(uint64_t oid)
{
	struct request *req, *tmp;
	LIST_HEAD(pending_list);

	sd_mutex_lock(&sys->req_wait_lock);
	list_splice_init(&sys->req_wait_queue, &pending_list);
	sd_mutex_unlock(&sys->req_wait_lock);

	list_for_each_entry_safe(req, tmp, &pending_list, request_list) {
		if (req->local_oid != oid)
			continue;
		sd_debug("retry %016" PRIx64, req->local_oid);
		del_requeue_request(req);
	}
	sd_mutex_lock(&sys->req_wait_lock);
	list_splice_init(&pending_list, &sys->req_wait_queue);
	sd_mutex_unlock(&sys->req_wait_lock);
}

/*
 * Wake up the requests sleeping in wait_for_requests_drain().
 *
 * This is called every time a request is freed (on the main thread) and every
 * time an NVMe command completes (on the queue threads), so the callers take
 * the lock only when someone is actually waiting for the drain.
 */
void wakeup_drain_waiters(void)
{
	sd_mutex_lock(&sys->drain_lock);
	sd_cond_broadcast(&sys->drain_cond);
	sd_mutex_unlock(&sys->drain_lock);
}

/*
 * Wait until this node has no outstanding request left, that is until every
 * request it has accepted has been processed and its reply has been sent back
 * to the requester, and until every NVMe command on its namespaces is done.
 *
 * 'req' is the request asking for the drain.  It is excluded from the
 * accounting, as are the other drain requests running in parallel, otherwise
 * two concurrent SD_OP_RESETs would wait for each other forever.
 *
 * While waiting, queue_request() fails new requests with SD_RES_RESET.  Once
 * the node is drained, 'drained' (if not NULL) runs with that still in force,
 * so nothing can have started in the meantime, and its result is returned.
 *
 * On a node which is kept busy by its clients the drain can time out, as their
 * requests in flight may take a while.  Return SD_RES_SUCCESS (or the result
 * of 'drained') when the node got drained, SD_RES_TIMEOUT when 'timeout'
 * seconds elapsed before that happened.
 */
worker_fn int wait_for_requests_drain(const struct request *req, int timeout,
				      int (*drained)(void))
{
	/* local requests are not accounted in nr_outstanding_reqs */
	bool accounted = !req->local;
	time_t deadline = time(NULL) + timeout;
	int ret = SD_RES_SUCCESS, nr;

	if (accounted)
		uatomic_inc(&sys->nr_drain_reqs);

	sd_mutex_lock(&sys->drain_lock);
	uatomic_inc(&sys->nr_drain_waiters);

	while ((nr = uatomic_read(&sys->nr_outstanding_reqs) -
		     uatomic_read(&sys->nr_drain_reqs) +
		     uatomic_read(&sys->nr_nvmet_cmds)) > 0) {
		if (time(NULL) >= deadline) {
			sd_err("timed out waiting for %d outstanding requests",
			       nr);
			ret = SD_RES_TIMEOUT;
			break;
		}
		sd_debug("waiting for %d outstanding requests", nr);
		/*
		 * Waking up once a second lets us check the deadline and makes
		 * the wait robust against a missed wake up.
		 */
		sd_cond_wait_timeout(&sys->drain_cond, &sys->drain_lock, 1);
	}
	/*
	 * Not under drain_lock: the requests and NVMe commands completing
	 * meanwhile take it to wake us up.
	 */
	sd_mutex_unlock(&sys->drain_lock);

	if (ret == SD_RES_SUCCESS && drained)
		ret = drained();

	uatomic_dec(&sys->nr_drain_waiters);

	if (accounted)
		uatomic_dec(&sys->nr_drain_reqs);

	return ret;
}

void wakeup_all_requests(void)
{
	struct request *req, *tmp;
	LIST_HEAD(pending_list);

	sd_mutex_lock(&sys->req_wait_lock);
	list_splice_init(&sys->req_wait_queue, &pending_list);
	sd_mutex_unlock(&sys->req_wait_lock);

	list_for_each_entry_safe(req, tmp, &pending_list, request_list) {
		sd_debug("%016"PRIx64, req->rq.obj.oid);
		del_requeue_request(req);
	}
}

static void queue_peer_request(struct request *req)
{
	sd_debug("%s %016" PRIx64, op_name(req->op), req->rq.obj.oid);
	req->local_oid = req->rq.obj.oid;
	if (req->local_oid) {
		if (check_request_epoch(req) < 0)
			return;
		if (request_in_recovery(req))
			return;
	}

	if (req->rq.flags & SD_FLAG_CMD_RECOVERY)
		req->rq.epoch = req->rq.obj.tgt_epoch;

	req->work.fn = do_process_work;
	req->work.done = io_op_done;

	if (req->rq.opcode == SD_OP_REMOVE_PEER)
		queue_work(sys->remove_peer_wqueue, &req->work);
	else
		queue_work(sys->peer_wqueue, &req->work);
}

/*
 * We make sure we write the exact number of copies to honor the promise of the
 * redundancy for strict mode. This means that after writing of targeted data,
 * they are redundant as promised and can withstand the random node failures.
 *
 * For example, with a 4:2 policy, we need at least write to 6 nodes with data
 * strip and parity strips. For non-strict mode, we allow to write successfully
 * only if the data are written fully with 4 nodes alive.
 */
static bool has_enough_zones(struct request *req)
{
	uint64_t oid = req->rq.obj.oid;

	return req->vinfo->nr_zones >= get_vdi_copy_number(oid_to_vid(oid));
}

static void free_local_request(struct request *req);
static inline void stat_request_end(struct request *req);

/*
 * Complete a local request submitted with exec_local_req_cb(), once the
 * last reference to it is gone. Doesn't need the main thread: local_done
 * callbacks may run on any thread (see exec_local_req_cb()).
 */
static void finish_local_request(struct request *req)
{
	req->local_done(req);
	free_local_request(req);
}

/*
 * Requests which must not be answered by a node which may have been
 * removed from the cluster, see sys_lease_expired()
 */
static inline bool is_fenced_op(const struct sd_op_template *op)
{
	return op && (is_peer_op(op) || is_gateway_op(op));
}

/*
 * Called right before a request is answered: whatever it did, it may
 * have been done after this node had been removed from the cluster, so
 * don't answer it then. Only SD_RES_KILLED is safe: the gateway of the
 * peer retries the request (on another node, once the cluster has moved
 * on), the nvmet target reports a path error, so the host retries on
 * another path.
 */
static inline void fence_request(struct request *req)
{
	if (is_fenced_op(req->op) && req->rp.result != SD_RES_KILLED &&
	    sys_lease_expired())
		req->rp.result = SD_RES_KILLED;
}

/*
 * Results which gateway_op_done() acts upon -- retrying the request, or
 * leaving the cluster on a local EIO -- and which therefore have to be
 * handled on the main thread. Keep in sync with gateway_op_done().
 */
static bool gateway_result_needs_main(int result)
{
	switch (result) {
	case SD_RES_OLD_NODE_VER:
	case SD_RES_NEW_NODE_VER:
	case SD_RES_NETWORK_ERROR:
	case SD_RES_WAIT_FOR_JOIN:
	case SD_RES_WAIT_FOR_FORMAT:
	case SD_RES_KILLED:
	case SD_RES_EIO:
		return true;
	default:
		return false;
	}
}

/* Main thread part of local_gateway_work(), for results needing it */
static void local_gateway_op_done(struct work *work)
{
	struct request *req = container_of(work, struct request, work);

	/*
	 * The work was queued as async, so the work queue left the done
	 * accounting to us. Do it before gateway_op_done() possibly frees
	 * or requeues the request, which queues the work afresh.
	 */
	finish_work_done(work);
	req->work.async = false;
	gateway_op_done(work);
}

/*
 * Gateway work for local requests submitted with exec_local_req_cb(): for
 * a final result, complete the request right here on the worker, instead
 * of bouncing it through the main thread just to call its local_done
 * callback -- one main thread wake-up and hand-off less for every
 * request. Results gateway_op_done() has to act upon still go through
 * the main thread (local_gateway_op_done()).
 *
 * The work is queued as async (see struct work): for a final result we
 * skip finish_work_fn(), which would only queue the work for its done
 * callback on the main thread, and do the done accounting ourselves.
 */
static void local_gateway_work(struct work *work)
{
	struct request *req = container_of(work, struct request, work);

	do_process_work(work);

	if (gateway_result_needs_main(req->rp.result)) {
		finish_work_fn(work);
		return;
	}

	/* Before completing the request, which frees the work */
	finish_work_done(work);
	if (refcount_dec(&req->refcnt) > 0)
		return;
	stat_request_end(req);
	fence_request(req);
	finish_local_request(req);
}

static void queue_gateway_request(struct request *req)
{
	struct sd_req *hdr = &req->rq;

	sd_debug("%s %016" PRIx64, op_name(req->op), hdr->obj.oid);
	/*
	 * Decide afresh on every attempt: a requeued request may have been
	 * local under the epoch it was first queued in, but not any more.
	 * Waiting for recovery of an object this node doesn't hold would
	 * have it recovered here, see oid_in_recovery().
	 */
	req->local_oid = is_access_local(req, hdr->obj.oid) ? hdr->obj.oid : 0;

	if (req->local_oid)
		if (request_in_recovery(req))
			return;

	if (RB_EMPTY_ROOT(&req->vinfo->vroot)) {
		sd_err("there is no living nodes");
		goto end_request;
	}
	if (sys->cinfo.flags & SD_CLUSTER_FLAG_STRICT &&
	    (hdr->opcode == SD_OP_CREATE_AND_WRITE_OBJ ||
	     hdr->opcode == SD_OP_WRITE_OBJ) &&
	    !has_enough_zones(req)) {
		sd_err("not enough zones available");
		goto end_request;
	}

	if (req->local && req->local_done) {
		req->work.fn = local_gateway_work;
		req->work.done = local_gateway_op_done;
		req->work.async = true;
	} else {
		req->work.fn = do_process_work;
		req->work.done = gateway_op_done;
		req->work.async = false;
	}

	if (hdr->opcode == SD_OP_REMOVE_OBJ)
		queue_work(sys->remove_wqueue, &req->work);
	else if (hdr->flags & SD_FLAG_CMD_FWD)
		queue_work(sys->gateway_fwd_wqueue, &req->work);
	else
		queue_work(sys->gateway_wqueue, &req->work);
	return;

end_request:
	req->rp.result = SD_RES_HALT;
	put_request(req);
	return;
}

static main_fn void fast_op_done(struct work *work)
{
	struct request *req = container_of(work, struct request, work);

	if (req->rp.result == SD_RES_SUCCESS) {
		put_request(req);
		return;
	}
	/* make the cluster operation after all, as if this didn't happen */
	sd_debug("%s: %s, ordering it with the cluster", op_name(req->op),
		 sd_strerror(req->rp.result));
	req->rp = req->fast_rp;
	queue_cluster_request(req);
}

static main_fn void prepare_op_done(struct work *work)
{
	struct request *req = container_of(work, struct request, work);

	if (req->rp.result != SD_RES_SUCCESS) {
		sd_err("%s: %s", op_name(req->op), sd_strerror(req->rp.result));
		put_request(req);
		return;
	}
	queue_cluster_request(req);
}

/*
 * Prepare a cluster operation on this node before it blocks the cluster, see
 * sd_op_template.prepare_work
 */
static void queue_prepare_request(struct request *req)
{
	sd_debug("%s", op_name(req->op));
	req->work.fn = do_prepare_work;
	req->work.done = prepare_op_done;
	queue_work(sys->io_wqueue, &req->work);
}

/*
 * Try a cluster operation which only reads on this node first, see
 * sd_op_template.process_fast
 */
static void queue_fast_request(struct request *req)
{
	sd_debug("%s", op_name(req->op));
	req->fast_rp = req->rp;
	req->work.fn = do_process_fast;
	req->work.done = fast_op_done;
	queue_work(sys->io_wqueue, &req->work);
}

static void queue_local_request(struct request *req)
{
	sd_debug("%s", op_name(req->op));
	req->work.fn = do_process_work;
	req->work.done = local_op_done;
	queue_work(sys->io_wqueue, &req->work);
}

/*
 * The request statistics are updated with atomic operations: gateway
 * requests submitted by exec_local_req_cb() can complete on a gateway
 * worker (see local_gateway_work()), concurrently with the main thread.
 */
static inline void stat_request_begin(struct request *req)
{
	struct sd_req *hdr = &req->rq;

	req->stat = true;

	if (is_peer_op(req->op)) {
		uatomic_inc(&sys->stat.r.peer_total_nr);
		uatomic_inc(&sys->stat.r.peer_active_nr);
		if (hdr->flags & SD_FLAG_CMD_WRITE)
			uatomic_add(&sys->stat.r.peer_total_rx, hdr->data_length);
		else
			uatomic_add(&sys->stat.r.peer_total_tx, hdr->data_length);

		switch (hdr->opcode) {
		case SD_OP_READ_PEER:
			uatomic_inc(&sys->stat.r.peer_total_read_nr);
			break;
		case SD_OP_WRITE_PEER:
		case SD_OP_CREATE_AND_WRITE_PEER:
			uatomic_inc(&sys->stat.r.peer_total_write_nr);
			break;
		case SD_OP_REMOVE_PEER:
			uatomic_inc(&sys->stat.r.peer_total_remove_nr);
			break;
		}
	} else if (is_gateway_op(req->op)) {
		uatomic_inc(&sys->stat.r.gway_total_nr);
		uatomic_inc(&sys->stat.r.gway_active_nr);
		if (hdr->flags & SD_FLAG_CMD_WRITE)
			uatomic_add(&sys->stat.r.gway_total_rx, hdr->data_length);
		else
			uatomic_add(&sys->stat.r.gway_total_tx, hdr->data_length);

		switch (hdr->opcode) {
		case SD_OP_READ_OBJ:
			uatomic_inc(&sys->stat.r.gway_total_read_nr);
			break;
		case SD_OP_WRITE_OBJ:
		case SD_OP_CREATE_AND_WRITE_OBJ:
			uatomic_inc(&sys->stat.r.gway_total_write_nr);
			break;
		case SD_OP_DISCARD_OBJ:
			uatomic_inc(&sys->stat.r.gway_total_remove_nr);
			break;
		}
	} else if (hdr->opcode == SD_OP_FLUSH_VDI) {
		uatomic_inc(&sys->stat.r.gway_total_nr);
		uatomic_inc(&sys->stat.r.gway_active_nr);
		uatomic_inc(&sys->stat.r.gway_total_flush_nr);
	}
}

static inline void stat_request_end(struct request *req)
{
	struct sd_req *hdr = &req->rq;

	if (!req->stat)
		return;

	if (is_peer_op(req->op))
		uatomic_dec(&sys->stat.r.peer_active_nr);
	else if (is_gateway_op(req->op))
		uatomic_dec(&sys->stat.r.gway_active_nr);
	else if (hdr->opcode == SD_OP_FLUSH_VDI)
		uatomic_dec(&sys->stat.r.gway_active_nr);
}

void queue_request(struct request *req)
{
	struct sd_req *hdr = &req->rq;
	struct sd_rsp *rsp = &req->rp;

	/*
	 * Check the protocol version for all internal commands, and public
	 * commands that have it set.  We can't enforce it on all public
	 * ones as it isn't a mandatory part of the public protocol.
	 */
	if (hdr->opcode >= 0x80) {
		if (hdr->proto_ver != SD_SHEEP_PROTO_VER) {
			rsp->result = SD_RES_VER_MISMATCH;
			goto done;
		}
	} else if (hdr->proto_ver) {
		if (hdr->proto_ver > SD_PROTO_VER) {
			rsp->result = SD_RES_VER_MISMATCH;
			goto done;
		}
	}

	req->op = get_sd_op(hdr->opcode);
	if (!req->op) {
		sd_err("invalid opcode %d", hdr->opcode);
		rsp->result = SD_RES_INVALID_PARMS;
		goto done;
	}
	if (unlikely(uatomic_read(&sys->nr_drain_waiters) > 0)) {
		sd_debug("%s aborting due to reset", op_name(req->op));
		rsp->result = SD_RES_RESET;
		goto done;
	}

	switch (sys_get_status()) {
	case SD_STATUS_KILLED:
		rsp->result = SD_RES_KILLED;
		goto done;
	case SD_STATUS_SHUTDOWN:
		rsp->result = SD_RES_SHUTDOWN;
		goto done;
	case SD_STATUS_WAIT:
		if (!is_force_op(req->op)) {
			if (sys->cinfo.ctime == 0)
				rsp->result = SD_RES_WAIT_FOR_FORMAT;
			else
				rsp->result = SD_RES_WAIT_FOR_JOIN;
			goto done;
		}
		break;
	default:
		break;
	}

	if (is_fenced_op(req->op) && sys_lease_expired()) {
		rsp->result = SD_RES_KILLED;
		goto done;
	}

	req->vinfo = get_vnode_info();
	stat_request_begin(req);
	if (is_peer_op(req->op)) {
		queue_peer_request(req);
	} else if (is_gateway_op(req->op)) {
		hdr->epoch = sys->cinfo.epoch;
		queue_gateway_request(req);
	} else if (is_local_op(req->op)) {
		hdr->epoch = sys->cinfo.epoch;
		queue_local_request(req);
	} else if (is_cluster_op(req->op)) {
		hdr->epoch = sys->cinfo.epoch;
		if (has_process_fast(req->op))
			queue_fast_request(req);
		else if (has_prepare_work(req->op))
			queue_prepare_request(req);
		else
			queue_cluster_request(req);
	} else {
		sd_err("unknown operation %d", hdr->opcode);
		rsp->result = SD_RES_SYSTEM_ERROR;
		goto done;
	}

	return;
done:
	sd_debug("%s, %d error %s", op_name(req->op),
		 sys_get_status(), sd_strerror(rsp->result));

	put_request(req);
}

static void retry_request_timeout(void *arg)
{
	struct request *req = arg;

	queue_request(req);
}

void requeue_request(struct request *req, unsigned int max_delay)
{
	unsigned int delay;

	if (req->vinfo) {
		put_vnode_info(req->vinfo);
		req->vinfo = NULL;
	}
	stat_request_end(req);

	req->retry_count++;
	if (req->retry_count % REQUEST_RETRY_WARN_COUNT == 0)
		sd_warn("op %s still retrying after %u attempts, last result "
			"'%s', epoch %" PRIu32 ", sys epoch %" PRIu32,
			op_name(req->op), req->retry_count,
			sd_strerror(req->rp.result), req->rq.epoch,
			sys->cinfo.epoch);

	/* Eagerly retry when no delay is given or until we need to back off */
	if (!max_delay || req->retry_count <= REQUEST_RETRY_FAST) {
		queue_request(req);
		return;
	}
	/* Delay with backoff to give the peer some time to recover */
	delay = 1U << MIN(req->retry_count - REQUEST_RETRY_FAST, 10);
	delay = MIN(delay, REQUEST_RETRY_MAX_DELAY);

	req->retry_timer.callback = retry_request_timeout;
	req->retry_timer.data = req;
	add_timer(&req->retry_timer, delay);
}


static struct request *alloc_local_request(void *data, int data_length)
{
	struct request *req;

	req = xzalloc(sizeof(struct request));
	if (data_length) {
		req->data_length = data_length;
		req->data = data;
	}

	req->local = true;
	INIT_LIST_NODE(&req->request_list);
	INIT_LIST_NODE(&req->pending_list);
	refcount_set(&req->refcnt, 1);

	return req;
}

static void free_local_request(struct request *req)
{
	put_vnode_info(req->vinfo);
	free(req);
}

static void submit_local_request(struct request *req)
{
	sd_mutex_lock(&sys->local_req_lock);
	list_add_tail(&req->request_list, &sys->local_req_queue);
	sd_mutex_unlock(&sys->local_req_lock);

	eventfd_xwrite(sys->local_req_efd, 1);
}

/*
 * Exec the request locally and synchronously.
 *
 * This function takes advantage of gateway's retry mechanism and can be only
 * called from worker thread.
 */
worker_fn int exec_local_req(struct sd_req *rq, void *data)
{
	struct request *req;
	int ret;

	req = alloc_local_request(data, rq->data_length);
	req->rq = *rq;
	req->local_req_efd = eventfd(0, 0);
	if (req->local_req_efd < 0) {
		sd_err("eventfd failed, %m");
		/* Fake the result to ask for retry */
		req->rp.result = SD_RES_NETWORK_ERROR;
		goto out;
	}

	submit_local_request(req);
	eventfd_xread(req->local_req_efd);
out:
	/* fill rq with response header as exec_req does */
	memcpy(rq, &req->rp, sizeof(req->rp));

	close(req->local_req_efd);
	ret = req->rp.result;
	free_local_request(req);

	return ret;
}

/*
 * Exec the request locally and asynchronously.
 *
 * Unlike exec_local_req(), this returns immediately without blocking
 * the calling thread. 'done' is invoked from put_request() (which
 * always runs on the main thread) once the request completes; req is
 * valid for the duration of that call (req->rp holds the result,
 * req->data the I/O buffer) and is freed by put_request() right
 * after 'done' returns, so 'done' must not free it itself.
 */
worker_fn void exec_local_req_cb(struct sd_req *rq, void *data,
				 local_req_cb_t done, void *arg)
{
	struct request *req;

	req = alloc_local_request(data, rq->data_length);
	req->rq = *rq;
	req->local_done = done;
	req->local_done_arg = arg;

	submit_local_request(req);
}

worker_fn struct request_iocb *local_req_init(void)
{
	struct request_iocb *iocb = xzalloc(sizeof(*iocb));

	iocb->efd = eventfd(0, EFD_SEMAPHORE);
	if (iocb->efd < 0) {
		sd_err("eventfd failed, %m");
		free(iocb);
		return NULL;
	}
	iocb->result = SD_RES_SUCCESS;
	return iocb;
}

worker_fn int local_req_wait(struct request_iocb *iocb)
{
	int ret;

	for (uint32_t i = 0; i < iocb->count; i++)
		eventfd_xread(iocb->efd);

	ret = iocb->result;
	close(iocb->efd);
	free(iocb);
	return ret;
}

struct areq_work {
	struct sd_req rq;
	void *data;
	struct request_iocb *iocb;
	int result;

	struct work work;
};

static void local_req_async_work(struct work *work)
{
	struct areq_work *areq = container_of(work, struct areq_work, work);

	areq->result = exec_local_req(&areq->rq, areq->data);
}

static void local_req_async_main(struct work *work)
{
	struct areq_work *areq = container_of(work, struct areq_work, work);

	if (unlikely(areq->result != SD_RES_SUCCESS))
		areq->iocb->result = areq->result;

	eventfd_xwrite(areq->iocb->efd, 1);
	free(areq);
}

worker_fn int exec_local_req_async(struct sd_req *rq, void *data,
				   struct request_iocb *iocb)
{
	struct areq_work *areq;

	areq = xzalloc(sizeof(*areq));
	areq->rq = *rq;
	areq->data = data;
	areq->iocb = iocb;
	areq->work.fn = local_req_async_work;
	areq->work.done = local_req_async_main;

	queue_work(sys->areq_wqueue, &areq->work);

	iocb->count++;

	return SD_RES_SUCCESS;
}

struct request *alloc_request(struct client_info *ci, uint32_t data_length)
{
	struct request *req;

	req = zalloc(sizeof(struct request));
	if (!req)
		return NULL;
	ci->ci_num_reqs++;
	if (ci->ci_num_reqs > ci->ci_max_reqs)
		ci->ci_max_reqs = ci->ci_num_reqs;

	if (data_length) {
		int ret;

		req->data_length = data_length;
		ret = posix_memalign((void **)&req->data, getpagesize(), data_length);
		if (ret) {
			free(req);
			return NULL;
		}
		memset(req->data, 0, req->data_length);
	}

	req->ci = ci;
	refcount_inc(&ci->refcnt);

	refcount_set(&req->refcnt, 1);
	INIT_LIST_NODE(&req->request_list);
	INIT_LIST_NODE(&req->pending_list);
	uatomic_inc(&sys->nr_outstanding_reqs);
	return req;
}

void free_request(struct request *req)
{
	struct client_info *ci = req->ci;

	uatomic_dec(&sys->nr_outstanding_reqs);
	if (unlikely(uatomic_read(&sys->nr_drain_waiters) > 0))
		wakeup_drain_waiters();

	refcount_dec(&req->ci->refcnt);
	put_vnode_info(req->vinfo);
	free(req->data);
	free(req);
	ci->ci_num_reqs--;
}

main_fn void put_request(struct request *req)
{
	struct client_info *ci = req->ci;

	if (refcount_dec(&req->refcnt) > 0)
		return;

	stat_request_end(req);
	fence_request(req);

	if (req->local) {
		if (req->local_done)
			finish_local_request(req);
		else
			eventfd_xwrite(req->local_req_efd, 1);
	} else {
		if (ci->conn.dead) {
			/*
			 * free_request should be called prior to
			 * clear_client_info because refcnt of ci will
			 * be decreased in free_request. Otherwise, ci
			 * cannot be freed in clear_client_info.
			 */
			free_request(req);
			clear_client_info(ci);
		} else {
			list_add_tail(&req->request_list, &ci->done_reqs);

			switch (ci->type) {
			case CLIENT_INFO_TYPE_DEFAULT:
				if (ci->tx_req == NULL)
					/* There is no request being sent. */
					if (conn_tx_on(&ci->conn)) {
						sd_err("switch on sending flag"
						       " failure, connection"
						       " maybe closed");
						/*
						 * should not free_request(req)
						 * here because it is already
						 * in done list
						 * clear_client_info will free
						 * it
						 */
						clear_client_info(ci);
					}
				break;
#ifdef HAVE_RDMA
			case CLIENT_INFO_TYPE_RDMA:
				rdma_send_reply(ci);
				break;
#endif
			default:
				panic("unknown type of client info: %d",
				      ci->type);
				break;
			}
		}
	}
}

main_fn void get_request(struct request *req)
{
	refcount_inc(&req->refcnt);
}

/* completion of the (optional) asynchronous body read that follows the
 * header, or a stand-in for it when there is no body to read */
static void rx_read_data_done(int res, void *data)
{
	struct client_info *ci = data;
	struct connection *conn = &ci->conn;

	if (res) {
		sd_err("failed to read data");
		conn->dead = true;
	}

	tracepoint(request, rx_work, conn->fd, &ci->rx_work, ci->rx_req,
		   ci->rx_hdr.opcode);
	finish_work_fn(&ci->rx_work);
}

/* completion of the asynchronous header read */
static void rx_read_header_done(int res, void *data)
{
	struct client_info *ci = data;
	struct connection *conn = &ci->conn;
	struct request *req;

	if (res) {
		conn->dead = true;
		finish_work_fn(&ci->rx_work);
		return;
	}

	req = alloc_request(ci, ci->rx_hdr.data_length);
	if (!req) {
		sd_err("failed to allocate request");
		conn->dead = true;
		finish_work_fn(&ci->rx_work);
		return;
	}
	ci->rx_req = req;

	/* use le_to_cpu */
	memcpy(&req->rq, &ci->rx_hdr, sizeof(req->rq));

	if (ci->rx_hdr.data_length && ci->rx_hdr.flags & SD_FLAG_CMD_WRITE) {
		if (net_tls_active(conn->fd)) {
			rx_read_data_done(net_tls_read_all(conn->fd, req->data,
						ci->rx_hdr.data_length), ci);
			return;
		}
		aio_read(conn->fd, req->data, ci->rx_hdr.data_length,
			 rx_read_data_done, ci);
		return;
	}

	rx_read_data_done(0, ci);
}

static void rx_work(struct work *work)
{
	struct client_info *ci = container_of(work, struct client_info,
					      rx_work);
	struct connection *conn = &ci->conn;

	if (conn->tls) {
		/*
		 * The first data on a TLS connection is the ClientHello.
		 * Don't wait for a request afterwards: pooled connections
		 * may stay idle.  rx_main() re-arms rx without a request.
		 */
		if (!net_tls_active(conn->fd)) {
			if (net_tls_handshake(conn->fd, true) < 0) {
				sd_err("TLS handshake with %s:%d failed: %m",
				       conn->ipstr, conn->port);
				conn->dead = true;
				finish_work_fn(&ci->rx_work);
				return;
			}
			if (!net_tls_pending(conn->fd)) {
				finish_work_fn(&ci->rx_work);
				return;
			}
		}
		/* aio would bypass the TLS session */
		rx_read_header_done(net_tls_read_all(conn->fd, &ci->rx_hdr,
						     sizeof(ci->rx_hdr)), ci);
		return;
	}

	aio_read(conn->fd, &ci->rx_hdr, sizeof(ci->rx_hdr),
		 rx_read_header_done, ci);
}

static void queue_rx(struct client_info *ci);

static void rx_main(struct work *work)
{
	struct client_info *ci = container_of(work, struct client_info,
					      rx_work);
	struct request *req = ci->rx_req;
	bool more;

	ci->rx_req = NULL;

	if (ci->conn.dead) {
		if (req)
			free_request(req);

		finish_work_done(work);
		refcount_dec(&ci->refcnt);
		clear_client_info(ci);
		return;
	}

	/*
	 * Data the TLS library already decrypted (e.g. pipelined requests)
	 * won't make the fd readable, so receive it right away.
	 */
	more = net_tls_pending(ci->conn.fd);
	if (!more && conn_rx_on(&ci->conn))
		sd_err("switch on receiving flag failure, "
				"connection maybe closed");

	/* the TLS handshake completed without a request */
	if (!req) {
		finish_work_done(work);
		if (more)
			queue_rx(ci);
		refcount_dec(&ci->refcnt);
		return;
	}

	if (is_logging_op(get_sd_op(req->rq.opcode))) {
		sd_info("req=%p, fd=%d, client=%s:%d, max=%u, op=%s, data=%s",
			req,
			ci->conn.fd,
			ci->conn.ipstr, ci->conn.port,
			ci->ci_max_reqs,
			op_name(get_sd_op(req->rq.opcode)),
			data_to_str(req->data, req->rq.data_length));
	} else {
		sd_debug("%d, %s:%d, %u",
			 ci->conn.fd,
			 ci->conn.ipstr,
			 ci->conn.port,
			 ci->ci_max_reqs);
	}

	tracepoint(request, rx_main, ci->conn.fd, work, req);
	finish_work_done(work);
	if (more)
		queue_rx(ci);
	refcount_dec(&ci->refcnt);
	queue_request(req);
}

static void tx_write_done(int res, void *data)
{
	struct client_info *ci = data;

	if (res) {
		sd_err("failed to send a request");
		ci->conn.dead = true;
	}

	tracepoint(request, tx_work, ci->conn.fd, &ci->tx_work, ci->tx_req);
	finish_work_fn(&ci->tx_work);
}

static void tx_work(struct work *work)
{
	struct client_info *ci = container_of(work, struct client_info,
					      tx_work);
	struct connection *conn = &ci->conn;
	struct request *req = ci->tx_req;
	struct iovec iov[2];
	int iovcnt = 1;

	/* use cpu_to_le */
	memcpy(&ci->tx_rsp, &req->rp, sizeof(ci->tx_rsp));

	ci->tx_rsp.epoch = sys->cinfo.epoch;
	ci->tx_rsp.opcode = req->rq.opcode;
	ci->tx_rsp.id = req->rq.id;

	iov[0].iov_base = &ci->tx_rsp;
	iov[0].iov_len = sizeof(ci->tx_rsp);
	if (ci->tx_rsp.data_length) {
		iov[1].iov_base = req->data;
		iov[1].iov_len = ci->tx_rsp.data_length;
		iovcnt = 2;
	}

	if (net_tls_active(conn->fd)) {
		tx_write_done(net_tls_writev_all(conn->fd, iov, iovcnt), ci);
		return;
	}
	aio_writev(conn->fd, iov, iovcnt, tx_write_done, ci);
}

static void tx_main(struct work *work)
{
	struct client_info *ci = container_of(work, struct client_info,
					      tx_work);

	tracepoint(request, tx_main, ci->conn.fd, work, ci->tx_req);

	refcount_dec(&ci->refcnt);

	if (is_logging_op(ci->tx_req->op)) {
		sd_info("req=%p, fd=%d, client=%s:%d, op=%s, result=%02X",
			ci->tx_req,
			ci->conn.fd,
			ci->conn.ipstr,
			ci->conn.port,
			op_name(ci->tx_req->op),
			ci->tx_req->rp.result);
	} else {
		sd_debug("%d, %s:%d",
			 ci->conn.fd,
			 ci->conn.ipstr,
			 ci->conn.port);
	}

	free_request(ci->tx_req);
	ci->tx_req = NULL;

	if (ci->conn.dead) {
		finish_work_done(work);
		clear_client_info(ci);
		return;
	}

	if (!list_empty(&ci->done_reqs))
		if (conn_tx_on(&ci->conn))
			sd_err("switch on sending flag failure, "
					"connection maybe closed");

	finish_work_done(work);
}

static void destroy_client(struct client_info *ci)
{
#ifdef HAVE_RDMA
	if (ci->type == CLIENT_INFO_TYPE_RDMA) {
		rdma_destroy_connection(ci);
		return;
	}
#endif
	sd_debug("connection from: %s:%d", ci->conn.ipstr, ci->conn.port);
	net_close(ci->conn.fd);
	free(ci);
}

void clear_client_info(struct client_info *ci)
{
	struct request *req, *tmp;

	tracepoint(request, clear_client, ci->conn.fd);

	sd_debug("connection seems to be dead");

	list_for_each_entry_safe(req, tmp, &ci->done_reqs, request_list) {
		list_del(&req->request_list);
		free_request(req);
	}

#ifdef HAVE_RDMA
	if (ci->type != CLIENT_INFO_TYPE_RDMA)
#endif
		unregister_event(ci->conn.fd);

	sd_debug("refcnt:%d, fd:%d, %s:%d", refcount_read(&ci->refcnt),
		 ci->conn.fd, ci->conn.ipstr, ci->conn.port);

	if (refcount_read(&ci->refcnt))
		return;

	destroy_client(ci);
}

static struct client_info *create_client(int fd)
{
	struct client_info *ci;
	struct sockaddr_storage from;
	socklen_t namesize = sizeof(from);

	ci = zalloc(sizeof(*ci));
	if (!ci)
		return NULL;

	ci->type = CLIENT_INFO_TYPE_DEFAULT;

	if (getpeername(fd, (struct sockaddr *)&from, &namesize)) {
		free(ci);
		return NULL;
	}

	switch (from.ss_family) {
	case AF_INET:
		ci->conn.port = ntohs(((struct sockaddr_in *)&from)->sin_port);
		inet_ntop(AF_INET, &((struct sockaddr_in *)&from)->sin_addr,
				ci->conn.ipstr, sizeof(ci->conn.ipstr));
		break;
	case AF_INET6:
		ci->conn.port = ntohs(((struct sockaddr_in6 *)&from)->sin6_port);
		inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&from)->sin6_addr,
				ci->conn.ipstr, sizeof(ci->conn.ipstr));
		break;
	}

	ci->conn.fd = fd;
	ci->conn.events = EPOLLIN;
	refcount_set(&ci->refcnt, 0);

	INIT_LIST_HEAD(&ci->done_reqs);

	tracepoint(request, create_client, fd);

	return ci;
}

/* receive the next request; rx must be switched off */
static void queue_rx(struct client_info *ci)
{
	/*
	 * Increment refcnt so that the client_info isn't freed while
	 * rx_work uses it.
	 */
	refcount_inc(&ci->refcnt);
	ci->rx_work.fn = rx_work;
	ci->rx_work.done = rx_main;
	ci->rx_work.async = true;
	tracepoint(request, queue_request, ci->conn.fd, &ci->rx_work, 1);
	queue_work(sys->net_wqueue, &ci->rx_work);
}

static void client_handler(int fd, int events, void *data)
{
	struct client_info *ci = (struct client_info *)data;

	if (events & (EPOLLERR | EPOLLHUP))
		ci->conn.dead = true;
	/*
	 * Although dead is true, ci might not be freed immediately
	 * because of refcnt. Never mind, we will complete it later
	 * as long as dead is true.
	 */
	if (ci->conn.dead)
		return clear_client_info(ci);

	if (events & EPOLLIN) {
		if (conn_rx_off(&ci->conn) != 0) {
			sd_err("switch off receiving flag failure, "
					"connection maybe closed");
			return;
		}
		queue_rx(ci);
	}

	if (events & EPOLLOUT) {
		if (conn_tx_off(&ci->conn) != 0) {
			sd_err("switch off sending flag failure, "
					"connection maybe closed");
			return;
		}

		sd_assert(ci->tx_req == NULL);
		ci->tx_req = list_first_entry(&ci->done_reqs, struct request,
					      request_list);
		list_del(&ci->tx_req->request_list);

		/*
		 * Increment refcnt so that the client_info isn't freed while
		 * tx_work uses it.
		 */
		refcount_inc(&ci->refcnt);
		ci->tx_work.fn = tx_work;
		ci->tx_work.done = tx_main;
		ci->tx_work.async = true;
		tracepoint(request, queue_request, fd, &ci->tx_work, 0);
		queue_work(sys->net_wqueue, &ci->tx_work);
	}
}

static void listen_handler(int listen_fd, int events, void *data)
{
	struct sockaddr_storage from;
	socklen_t namesize;
	int fd, ret;
	struct client_info *ci;
	bool is_inet_socket = *(bool *)data;

	if (sys_get_status() == SD_STATUS_SHUTDOWN) {
		sd_debug("unregistering connection %d", listen_fd);
		unregister_event(listen_fd);
		return;
	}

	namesize = sizeof(from);
	fd = accept(listen_fd, (struct sockaddr *)&from, &namesize);
	if (fd < 0) {
		sd_err("failed to accept a new connection: %m");
		return;
	}

	if (is_inet_socket) {
		ret = set_nodelay(fd);
		if (ret) {
			close(fd);
			return;
		}
	}

	ci = create_client(fd);
	if (!ci) {
		close(fd);
		return;
	}
	/* local (unix domain) clients are trusted */
	ci->conn.tls = is_inet_socket && net_tls_enabled();

	ret = register_event(fd, client_handler, ci);
	if (ret) {
		destroy_client(ci);
		return;
	}

	sd_debug("accepted a new connection: %d", fd);
}

struct sd_mutex listening_fd_mutex = SD_MUTEX_INITIALIZER;
static LIST_HEAD(listening_fd_list);

struct listening_fd {
	int fd;
	struct list_node list;
};

static int create_listen_port_fn(int fd, void *data)
{
	struct listening_fd *new_fd;
	int ret;

	new_fd = xzalloc(sizeof(*new_fd));
	new_fd->fd = fd;
	sd_mutex_lock(&listening_fd_mutex);
	list_add_tail(&new_fd->list, &listening_fd_list);
	sd_mutex_unlock(&listening_fd_mutex);

	ret = register_event(fd, listen_handler, data);
	if (ret) {
		sd_mutex_lock(&listening_fd_mutex);
		list_del(&new_fd->list);
		sd_mutex_unlock(&listening_fd_mutex);
		free(new_fd);
	}
	return ret;
}

void unregister_listening_fds(void)
{
	struct listening_fd *fd, *tmp;

	sd_mutex_lock(&listening_fd_mutex);
	list_for_each_entry_safe(fd, tmp, &listening_fd_list, list) {
		sd_debug("unregistering fd: %d", fd->fd);
		list_del(&fd->list);
		unregister_event(fd->fd);
		free(fd);
	}
	sd_mutex_unlock(&listening_fd_mutex);
}

int create_listen_port(const char *bindaddr, int port)
{
	static bool is_inet_socket = true;
#ifdef HAVE_SYSTEMD
	int num_fds, i, ret = 0;

	num_fds = sd_listen_fds(0);
	for (i = 0; i < num_fds; i++) {
		ret = create_listen_port_fn(SD_LISTEN_FDS_START + i,
					    &is_inet_socket);
		if (ret)
			return ret;
	}
	if (num_fds)
		return ret;
#endif
	return create_listen_ports(bindaddr, port, create_listen_port_fn,
				   &is_inet_socket);
}

int init_unix_domain_socket(const char *dir)
{
	static bool is_inet_socket;
	char unix_path[PATH_MAX];

	snprintf(unix_path, sizeof(unix_path), "%s/sock", dir);
	unlink(unix_path);

	return create_unix_domain_socket(unix_path, create_listen_port_fn,
					 &is_inet_socket);
}

static void local_req_handler(int listen_fd, int events, void *data)
{
	struct request *req, *tmp;
	LIST_HEAD(pending_list);

	if (events & EPOLLERR)
		sd_err("request handler error");

	eventfd_xread(listen_fd);

	sd_mutex_lock(&sys->local_req_lock);
	list_splice_init(&sys->local_req_queue, &pending_list);
	sd_mutex_unlock(&sys->local_req_lock);

	list_for_each_entry_safe(req, tmp, &pending_list, request_list) {
		list_del(&req->request_list);
		queue_request(req);
	}
}

void local_request_init(void)
{
	sd_init_mutex(&sys->local_req_lock);
	sd_init_mutex(&sys->req_wait_lock);
	sd_init_mutex(&sys->drain_lock);
	sd_cond_init(&sys->drain_cond);
	sys->local_req_efd = eventfd(0, EFD_NONBLOCK);
	if (sys->local_req_efd < 0)
		panic("failed to init local req efd");
	register_event(sys->local_req_efd, local_req_handler, NULL);
}

/**
 * sheep_exec_req - execute a sheep request
 * @nid: Node id
 * @hdr: request header
 * @buf: data buffer
 *
 * returns: 0 on success, a negative error number on failure to
 * send request, or an SD_RES_XX status if the request itself failed.
 */
worker_fn int sheep_exec_req(const struct node_id *nid, struct sd_req *hdr,
			     void *buf)
{
	struct sd_rsp *rsp = (struct sd_rsp *)hdr;
	int ret;

#ifdef HAVE_RDMA
	if (transport_type_is_rdma(nid->type)) {
		ret = rdma_exec_req(nid, hdr, buf, sheep_need_retry,
				    hdr->epoch, MAX_RETRY_COUNT);
		if (ret < 0)
			sd_debug("remote node might have gone away");

		return ret < 0 ? ret : rsp->result;
	}
#endif

	struct sockfd *sfd;

	sfd = sockfd_cache_get(nid);
	if (!sfd) {
		sd_debug("sockfd cache lookup failed");
		return -ESTALE;
	}

	ret = exec_req(sfd->fd, hdr, buf, sheep_need_retry, hdr->epoch,
		       MAX_RETRY_COUNT);
	if (ret < 0) {
		sd_debug("remote node might have gone away");
		sockfd_cache_del(nid, sfd);
		return -errno;
	}
	ret = rsp->result;
	sockfd_cache_put(nid, sfd);

	return ret;
}

bool sheep_need_retry(uint32_t epoch)
{
	return sys_epoch() == epoch;
}
