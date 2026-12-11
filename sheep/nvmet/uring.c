/* SPDX-License-Identifier: DUAL GPL-2.0/BSD */
/*
 * uring.c
 * Asynchronous VDI-backed I/O for NVMe-oF userspace emulation.
 *
 * Namespace reads/writes are submitted directly into sheepdog's own
 * (already-asynchronous) local request pipeline via
 * sd_read_object_async()/sd_write_object_async(), so no thread ever
 * blocks waiting for the cluster round-trip. Completions arrive on
 * the sheepdog main thread or, mostly, directly on the gateway worker
 * which processed the request (see local_gateway_work() in
 * sheep/request.c), possibly several of them concurrently, and are
 * handed to the connection's own io_uring loop (queue.c:queue_thread(), running on ep->pthread) via
 * ep->io_evtfd, so that ep/qes_map state continues to be touched
 * only from ep->pthread.
 *
 * Copyright (c) 2026 Hannes Reinecke <hare@suse.de>
 */
#include <stdio.h>
#include <pthread.h>
#include <sys/eventfd.h>

#include "sheep_priv.h"
#include "nofuse.h"
#include "nvme.h"
#include "ops.h"

/*
 * sd_write_object_async() flags for the writes of a namespace write
 * command: SD_FLAG_CMD_TGT, so that a write with our cached inode
 * invalidated fails with SD_RES_INODE_INVALIDATED (see
 * uring_refresh_and_retry()), and FUA if the host asked for it.
 */
static uint16_t uring_write_flags(struct ep_qe *qe)
{
	return SD_FLAG_CMD_TGT | (qe->fua ? SD_FLAG_CMD_FUA : 0);
}

static void uring_complete(struct nofuse_queue *ep, struct ep_qe *qe)
{
	pthread_mutex_lock(&ep->io_done_lock);
	list_add_tail(&qe->io_node, &ep->io_done_list);
	pthread_mutex_unlock(&ep->io_done_lock);

	if (eventfd_write(ep->io_evtfd, 1) < 0)
		ctrl_err(ep, "tag %#x eventfd_write error %d", qe->tag, errno);
}

static void uring_io_finish(struct ep_qe *qe, uint64_t oid,
			    off_t off, size_t len, int result)
{
	if (result == SD_RES_INODE_INVALIDATED) {
		qe->async_status = NVME_SC_CTRL_PATH_ERROR;
		return;
	}
	if (result == SD_RES_READONLY) {
		/* the VDI has become a snapshot, see ns_readonly_status() */
		qe->async_status = ns_readonly_status(qe->ns, oid);
		return;
	}
	if (result != SD_RES_SUCCESS) {
		if (sd_res_log_err(result))
			ctrl_err(qe->ep, "tag %d VDI oid %"PRIx64
				 " off %lu size %lu I/O error %s",
				 qe->tag, oid, off, len, sd_strerror(result));
		qe->async_status = sd_res_to_nvme_status(result);
	}
}

/* Request completion callback, see the comment at the top of this file. */
static void uring_io_done(struct request *req)
{
	struct ep_qe *qe = req->local_done_arg;

	if (req->rp.result == SD_RES_NO_OBJ &&
	    req->rq.opcode == SD_OP_READ_OBJ) {
		/*
		 * Sheepdog VDIs are sparse: an object that was never
		 * written simply doesn't exist yet. Reading it isn't a
		 * failure, it just means the LBA range reads as zero
		 * (same convention as e.g. dog_vdi_read()).
		 */
		memset(req->data, 0, req->data_length);
	} else if (qe->async_status == NVME_SC_SUCCESS)
		uring_io_finish(qe, req->rq.obj.oid,
				req->rq.obj.offset, req->data_length,
				req->rp.result);

	if (refcount_dec(&qe->async_pending) == 0)
		uring_complete(qe->ep, qe);
}

/*
 * Request completion callback for reading a chunk of a namespace, which
 * always reads our own data object for it first, whatever our cached
 * inode says: that might be outdated by a data object another node has
 * created since. Our cached inode only learns about that once we have
 * processed the invalidation the other node sent (or rather, once the
 * refresh read it makes us do has completed), but the host may well
 * read the data back through us before: the other node completes the
 * write as soon as it has processed the invalidation itself (observed
 * as zeroes read back right after the first write to an object).
 *
 * Whereas the data object of a write which has completed exists by now:
 * it is created before the inode is updated. So if our own data object
 * doesn't exist, this chunk hasn't been written to through this VDI,
 * and it reads as zeroes -- or from the object of the parent of a clone
 * our cached inode refers to instead. That one is still current: the
 * only update to such an entry is replacing it with our own.
 */
static void uring_read_own_done(struct request *req)
{
	struct ep_qe *qe = req->local_done_arg;
	uint64_t oid = req->rq.obj.oid;
	uint64_t idx = data_oid_to_idx(oid);
	uint32_t data_vid;

	if (req->rp.result == SD_RES_NO_OBJ) {
		sd_mutex_lock(&qe->ns->inode_lock);
		data_vid = sd_inode_get_vid(qe->ns->inode, idx);
		sd_mutex_unlock(&qe->ns->inode_lock);
		if (data_vid && data_vid != oid_to_vid(oid)) {
			sd_read_object_async(vid_to_data_oid(data_vid, idx),
					     req->data, req->data_length,
					     req->rq.obj.offset,
					     uring_io_done, qe);
			return;
		}
	}
	uring_io_done(req);
}

static void uring_write_retry_done(struct request *req)
{
	struct ep_qe *qe = req->local_done_arg;

	uring_io_finish(qe, req->rq.obj.oid,
			req->rq.obj.offset,
			req->data_length,
			req->rp.result);

	if (refcount_dec(&qe->async_pending) == 0)
		uring_complete(qe->ep, qe);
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
 */
struct uring_refresh_ctx {
	struct nofuse_refresh_waiter waiter;
	struct ep_qe *qe;
	uint64_t idx;
	off_t off;
	char *data;
	size_t len;
	bool is_inode_write;
};

static void uring_inode_write_done(struct request *req);
static void uring_write_object_complete(struct request *req);

/*
 * Runs from refresh_inode_done() in nofuse.c, once the shared namespace inode refresh this chunk was waiting for
 * has completed and qe->ns->inode has been updated.
 */
static void uring_refresh_done(struct nofuse_refresh_waiter *w, int result)
{
	struct uring_refresh_ctx *ctx =
		container_of(w, struct uring_refresh_ctx, waiter);
	struct ep_qe *qe = ctx->qe;

	if (result == SD_RES_SUCCESS && queue_quiescing(qe->ep)) {
		qe->async_status = NVME_SC_CTRL_PATH_ERROR;
		free(ctx);
		if (refcount_dec(&qe->async_pending) == 0)
			uring_complete(qe->ep, qe);
		return;
	}
	if (result != SD_RES_SUCCESS) {
		ctrl_err(qe->ep, "tag %d VDI %"PRIx32" inode refresh failed: %s",
			 qe->tag, qe->ns->vid, sd_strerror(result));
		qe->async_status = sd_res_to_nvme_status(result);
		free(ctx);
		if (refcount_dec(&qe->async_pending) == 0)
			uring_complete(qe->ep, qe);
		return;
	}

	if (ctx->is_inode_write) {
		off_t inode_off = offsetof(struct sd_inode, data_vdi_id[ctx->idx]);

		qe->inode_vid_buf = qe->ns->vid;
		sd_write_object_async(vid_to_vdi_oid(qe->ns->vid), 0,
				      (char *)&qe->inode_vid_buf,
				      sizeof(qe->inode_vid_buf),
				      inode_off, false, uring_write_flags(qe),
				      uring_inode_write_done, qe);
	} else {
		uint64_t oid, old_oid = 0;
		uint32_t inode_vid, data_vid;
		bool create = false, is_writeable;

		sd_mutex_lock(&qe->ns->inode_lock);
		inode_vid = qe->ns->inode->header.vdi_id;
		data_vid = sd_inode_get_vid(qe->ns->inode, ctx->idx);
		is_writeable = (inode_vid == data_vid);
		sd_mutex_unlock(&qe->ns->inode_lock);
		if (!data_vid)
			create = true;
		else if (!is_writeable) {
			create = true;
			old_oid = vid_to_data_oid(data_vid, ctx->idx);
		}
		oid = vid_to_data_oid(inode_vid, ctx->idx);
		sd_write_object_async(oid, old_oid, ctx->data, ctx->len,
				      ctx->off, create, uring_write_flags(qe),
				      uring_write_object_complete, qe);
	}
	free(ctx);
}

static void uring_refresh_and_retry(struct ep_qe *qe, uint64_t idx, off_t off,
				    char *data, size_t len, bool is_inode_write)
{
	struct uring_refresh_ctx *ctx = xmalloc(sizeof(*ctx));

	ctx->waiter.done = uring_refresh_done;
	ctx->qe = qe;
	ctx->idx = idx;
	ctx->off = off;
	ctx->data = data;
	ctx->len = len;
	ctx->is_inode_write = is_inode_write;

	/*
	 * Shares a single full inode refresh with every other chunk on
	 * this namespace that hit the same invalidation, instead of each
	 * issuing its own read of the whole data_vdi_id[] array.
	 */
	refresh_inode_async_wait(qe->ns, &ctx->waiter);
}

/*
 * Request completion callback, once the async inode-index write kicked off by uring_write_object_complete() below
 * has finished.
 */
static void uring_inode_write_done(struct request *req)
{
	struct ep_qe *qe = req->local_done_arg;
	uint64_t idx = (req->rq.obj.offset -
			offsetof(struct sd_inode, data_vdi_id)) /
		       sizeof(uint32_t);

	if (req->rp.result == SD_RES_INODE_INVALIDATED) {
		ctrl_info(qe->ep, "tag %d VDI %"PRIx32
			  " idx %"PRIx64" inode invalidated",
			  qe->tag, qe->ns->vid, idx);
		if (sys->all_nodes_optimized) {
			refresh_inode_async(qe->ns);
			qe->async_status = NVME_SC_CTRL_PATH_ERROR;
			goto out;
		}
		uring_refresh_and_retry(qe, idx, 0, NULL, 0, true);
		return;
	}
	/*
	 * Only the cache update for a *confirmed* inode-index write landing
	 * here, not an optimistic one made back when the data write first
	 * succeeded: this cache (qe->ns->inode) is shared by every qe on
	 * this namespace, and a concurrent chunk's invalidation refresh
	 * (refresh_inode_done() in nofuse.c) overwrites the whole
	 * data_vdi_id[] prefix from the server's view under the same
	 * inode_lock. If we'd set this idx's ownership here before the
	 * server actually durably recorded it, such a refresh landing in
	 * the gap could silently revert it back to unowned -- the index
	 * write below would still succeed, but the in-memory cache would
	 * disagree with disk, and a later read on this node would see
	 * stale/zeroed data instead of what was just written (observed as
	 * mkfs.xfs CRC errors with the io_uring backend). Holding
	 * inode_lock across the index write isn't an option either: it is
	 * a cluster request, and completion callbacks taking the lock may
	 * run on the main thread that request needs (see
	 * ns_discard_objects()). sheep/nvmet/vdi.c's synchronous write
	 * path still sets the entry optimistically before
	 * sd_inode_write_vid(), and so still has this window.
	 */
	if (req->rp.result == SD_RES_READONLY) {
		/* the VDI has become a snapshot, see ns_readonly_status() */
		qe->async_status = ns_readonly_status(qe->ns,
						      req->rq.obj.oid);
		goto out;
	}
	sd_mutex_lock(&qe->ns->inode_lock);
	sd_inode_set_vid(qe->ns->inode, idx,
			req->rp.result == SD_RES_SUCCESS ? qe->ns->vid : 0);
	sd_mutex_unlock(&qe->ns->inode_lock);
	if (req->rp.result != SD_RES_SUCCESS) {
		ctrl_err(qe->ep, "tag %d VDI %"PRIx32
			 " idx %"PRIx64" failed to update inode: %s",
			 qe->tag, qe->ns->vid, idx,
			 sd_strerror(req->rp.result));
		qe->async_status = sd_res_to_nvme_status(req->rp.result);
	}
 out:
	if (refcount_dec(&qe->async_pending) == 0)
		uring_complete(qe->ep, qe);
}

/*
 * Request completion callback, run on the main thread or a gateway
 * worker. sd_inode_write_vid() (like sd_write_object()) calls the
 * blocking exec_local_req(), which would deadlock the single-threaded
 * main reactor if called from there, and tie up a gateway worker
 * waiting for the main thread otherwise -- so the inode-index update
 * has to go through sd_write_object_async() like everything else in
 * this file, not through sd_inode_write_vid().
 */
static void uring_write_object_complete(struct request *req)
{
	struct ep_qe *qe = req->local_done_arg;
	uint64_t idx = data_oid_to_idx(req->rq.obj.oid);

	if (req->rp.result == SD_RES_INODE_INVALIDATED) {
		ctrl_info(qe->ep, "tag %d VDI %"PRIx32
			  " idx %"PRIx64" inode invalidated",
			  qe->tag, qe->ns->vid, idx);
		if (sys->all_nodes_optimized) {
			refresh_inode_async(qe->ns);
			qe->async_status = NVME_SC_CTRL_PATH_ERROR;
			goto out_done;
		}
		uring_refresh_and_retry(qe, idx, req->rq.obj.offset,
					req->data, req->data_length, false);
		return;
	}
	if (req->rp.result == SD_RES_NO_OBJ &&
	    req->rq.opcode == SD_OP_WRITE_OBJ &&
	    uatomic_add_return(&qe->stale_retries, 1) <= INODE_MAX_RETRY) {
		/*
		 * Our cached inode said the object exists, but it has been
		 * discarded through another node (ns_discard_objects()).
		 * That clears the inode entry before removing the object
		 * and invalidates the other nodes' cached inodes -- but the
		 * invalidation is a cluster message, which may not have
		 * reached this node yet when the host, having seen the
		 * discard complete, already writes to these blocks again.
		 * So the cache is stale: refresh it and retry, which then
		 * creates the object anew.
		 */
		ctrl_info(qe->ep, "tag %d VDI %"PRIx32
			  " idx %"PRIx64" object gone, refreshing",
			  qe->tag, qe->ns->vid, idx);
		uring_refresh_and_retry(qe, idx, req->rq.obj.offset,
					req->data, req->data_length, false);
		return;
	}
	if (req->rp.result != SD_RES_SUCCESS) {
		/* SD_RES_READONLY is expected while it gets replaced */
		if (req->rp.result != SD_RES_READONLY &&
		    sd_res_log_err(req->rp.result))
			ctrl_err(qe->ep, "tag %d VDI %"PRIx32
				 " idx %"PRIx64" write failed: %s",
				 qe->tag, qe->ns->vid, idx,
				 sd_strerror(req->rp.result));
		goto out_done;
	}
	if (req->rq.opcode == SD_OP_CREATE_AND_WRITE_OBJ) {
		off_t inode_off = offsetof(struct sd_inode, data_vdi_id[idx]);

		/*
		 * Don't update qe->ns->inode's cached ownership for idx
		 * here yet -- uring_inode_write_done() does that once the
		 * index write below actually confirms it server-side; see
		 * the comment there for why setting it optimistically here
		 * instead is unsafe.
		 *
		 * qe->inode_vid_buf, not a local variable: sd_write_object_async()
		 * only stores this pointer, it doesn't copy the bytes -- the
		 * actual write reads it back later, asynchronously, quite
		 * possibly after this function has already returned.
		 */
		qe->inode_vid_buf = qe->ns->vid;
		sd_write_object_async(vid_to_vdi_oid(qe->ns->vid), 0,
				      (char *)&qe->inode_vid_buf,
				      sizeof(qe->inode_vid_buf),
				      inode_off, false, uring_write_flags(qe),
				      uring_inode_write_done, qe);
		return;
	}
 out_done:
	uring_write_retry_done(req);
}

static int uring_submit_write(struct nofuse_queue *ep, struct ep_qe *qe)
{
	uint8_t *data = qe->data;
	size_t data_len = qe->data_len;
	off_t pos = qe->data_pos;

	if (!data_len)
		return NVME_SC_SUCCESS;

	refcount_set(&qe->async_pending,
		     (pos + data_len - 1) / SD_DATA_OBJ_SIZE -
		     pos / SD_DATA_OBJ_SIZE + 1);

	qe->async_status = NVME_SC_SUCCESS;
	qe->stale_retries = 0;
	while (data_len) {
		uint64_t idx = pos / SD_DATA_OBJ_SIZE;
		off_t off = pos % SD_DATA_OBJ_SIZE;
		size_t len = min(data_len, SD_DATA_OBJ_SIZE - off);
		uint64_t oid, old_oid = 0;
		uint32_t inode_vid, data_vid;
		bool create = false;
		bool is_writeable;

		sd_mutex_lock(&qe->ns->inode_lock);
		inode_vid = qe->ns->inode->header.vdi_id;
		data_vid = sd_inode_get_vid(qe->ns->inode, idx);
		is_writeable = (inode_vid == data_vid);
		sd_mutex_unlock(&qe->ns->inode_lock);
		if (!data_vid)
			create = true;
		else if (!is_writeable) {
			create = true;
			old_oid = vid_to_data_oid(data_vid, idx);
		}
		oid = vid_to_data_oid(inode_vid, idx);
		sd_write_object_async(oid, old_oid, (char *)data, len,
				      off, create, uring_write_flags(qe),
				      uring_write_object_complete, qe);
		data += len;
		pos += len;
		data_len -= len;
	}
	return -EINPROGRESS;
}

static int uring_submit_read(struct nofuse_queue *ep, struct ep_qe *qe)
{
	uint8_t *data = qe->data;
	size_t data_len = qe->data_len;
	off_t pos = qe->data_pos;

	if (!data_len)
		return NVME_SC_SUCCESS;

	/*
	 * One reference per chunk, plus one held by this loop, which keeps
	 * chunks completing early from completing the command before every
	 * chunk has been submitted. Only once nothing is in flight may we
	 * return a final status -- the caller then sends the response and
	 * releases the tag, freeing qe->data.
	 */
	refcount_set(&qe->async_pending,
		     (pos + data_len - 1) / SD_DATA_OBJ_SIZE -
		     pos / SD_DATA_OBJ_SIZE + 2);
	qe->async_status = NVME_SC_SUCCESS;

	while (data_len) {
		uint32_t idx = pos / SD_DATA_OBJ_SIZE;
		off_t off = pos % SD_DATA_OBJ_SIZE;
		size_t len = min(data_len, SD_DATA_OBJ_SIZE - off);
		uint32_t inode_vid;

		/* See uring_read_own_done() */
		sd_mutex_lock(&qe->ns->inode_lock);
		inode_vid = qe->ns->inode->header.vdi_id;
		sd_mutex_unlock(&qe->ns->inode_lock);
		sd_read_object_async(vid_to_data_oid(inode_vid, idx),
				     (char *)data, len, off,
				     uring_read_own_done, qe);
		data += len;
		pos += len;
		data_len -= len;
	}

	if (refcount_dec(&qe->async_pending))
		return -EINPROGRESS;
	/* Everything has completed already, including all async chunks */
	return qe->async_status;
}

/*
 * Requests transfer of a non-inline write's data via R2T/H2CData PDUs.
 * Submitting the write itself to the namespace backend happens later,
 * once that data has actually arrived (tcp_handle_h2c_data() calls
 * qe->ns_write(), set to uring_submit_write() by handle_write()).
 */
static int uring_prep_read(struct nofuse_queue *ep, struct ep_qe *qe)
{
	return ep->ops->prep_rma_read(ep, qe->tag);
}

/*
 * Asynchronous Dataset Management (deallocate), doing the same as the
 * synchronous ns_discard_ranges() in vdi.c (see there for the why), but
 * without blocking the queue thread on any cluster request:
 *
 *  - adjacent ranges are coalesced into extents;
 *  - the partial objects at either end of an extent get zeroes written
 *    over the range (DSM_ZERO), which for an object still shared with a
 *    snapshot creates a copy of our own, and so needs an inode index
 *    update afterwards (DSM_ZERO_INDEX);
 *  - the run of objects an extent covers completely gets its
 *    data_vdi_id[] entries cleared in one inode write (DSM_DISCARD),
 *    with the gateway reclaiming the dropped objects before completing
 *    it (SD_FLAG_CMD_SYNC_RECLAIM, see ns_discard_objects() in vdi.c).
 *
 * Steps are issued one at a time, each from the completion callback of
 * the previous one (on the main thread or a gateway worker), the first
 * one from uring_submit_dsm(). Running them serially keeps the semantics
 * of the synchronous version: the host may send overlapping ranges, or
 * several ranges ending within the same object, and steps on the same
 * object must not race each other. Steps with nothing to do -- zeroing
 * an object which doesn't exist, discarding objects which are all gone
 * already -- are skipped without a request.
 *
 * qe->async_pending holds a single reference while the command is in
 * flight, for wait_for_pending_io() in queue.c; the last step drops it
 * and hands the command back to the queue thread via uring_complete().
 */
enum uring_dsm_step {
	DSM_ZERO,
	DSM_ZERO_INDEX,
	DSM_DISCARD,
};

struct uring_dsm_ctx {
	struct nofuse_refresh_waiter waiter;
	struct ep_qe *qe;
	const struct nvme_dsm_range *range;
	int nr_ranges;
	/* next range descriptor to coalesce into an extent */
	int next_range;
	/* remaining bytes [pos, end) of the current extent */
	uint64_t pos;
	uint64_t end;
	/* the step in flight, and where it ends in the extent */
	enum uring_dsm_step step;
	uint64_t step_end;
	/* object index zeroed, or first one discarded */
	uint32_t idx;
	/* data written by the step in flight */
	void *buf;
	/* sd_write_object_async() doesn't copy, see qe->inode_vid_buf */
	uint32_t vid_buf;
	/* inode refreshes for the step in flight */
	unsigned int retries;
};

/*
 * Start the next extent: coalesce adjacent ranges, skipping empty ones.
 * Returns false if there are no ranges left.
 */
static bool uring_dsm_next_extent(struct uring_dsm_ctx *ctx)
{
	struct nofuse_namespace *ns = ctx->qe->ns;
	bool found = false;

	while (ctx->next_range < ctx->nr_ranges) {
		const struct nvme_dsm_range *r = &ctx->range[ctx->next_range];
		uint64_t s = le64toh(r->slba) * ns->blksize;
		uint64_t e = s + (uint64_t)le32toh(r->nlb) * ns->blksize;

		if (s == e) {
			ctx->next_range++;
			continue;
		}
		if (!found) {
			ctx->pos = s;
			ctx->end = e;
			found = true;
		} else if (s == ctx->end)
			ctx->end = e;
		else
			break;
		ctx->next_range++;
	}
	return found;
}

static void uring_dsm_advance(struct uring_dsm_ctx *ctx, uint64_t pos)
{
	ctx->pos = pos;
	ctx->retries = 0;
}

/*
 * Issue the next step at ctx->pos which actually has something to do.
 * Returns -EINPROGRESS once a request is in flight, or the final NVMe
 * status of the command if there is nothing left to do.
 */
static int uring_dsm_issue(struct uring_dsm_ctx *ctx);

static void uring_dsm_finish(struct uring_dsm_ctx *ctx, int status)
{
	struct ep_qe *qe = ctx->qe;

	free(ctx->buf);
	free(ctx);
	qe->async_status = status;
	if (refcount_dec(&qe->async_pending) == 0)
		uring_complete(qe->ep, qe);
}

static void uring_dsm_continue(struct uring_dsm_ctx *ctx)
{
	int ret = uring_dsm_issue(ctx);

	if (ret != -EINPROGRESS)
		uring_dsm_finish(ctx, ret);
}

static void uring_dsm_write_index(struct uring_dsm_ctx *ctx);

static void uring_dsm_refresh_done(struct nofuse_refresh_waiter *w,
				   int result)
{
	struct uring_dsm_ctx *ctx =
		container_of(w, struct uring_dsm_ctx, waiter);
	struct ep_qe *qe = ctx->qe;

	if (result != SD_RES_SUCCESS) {
		ctrl_err(qe->ep, "tag %d VDI %"PRIx32" inode refresh failed: %s",
			 qe->tag, qe->ns->vid, sd_strerror(result));
		uring_dsm_finish(ctx, sd_res_to_nvme_status(result));
		return;
	}
	/*
	 * Redo the step with the refreshed inode: a zeroing step looks up
	 * the object afresh (and is skipped if it's gone by now), a
	 * discard skips entries cleared meanwhile.
	 */
	if (ctx->step == DSM_ZERO_INDEX)
		uring_dsm_write_index(ctx);
	else
		uring_dsm_continue(ctx);
}

/*
 * Our cached inode is stale: refresh it, sharing the refresh with other
 * commands on this namespace (see uring_refresh_and_retry()), and redo
 * the step in flight once that has completed.
 */
static void uring_dsm_refresh_and_retry(struct uring_dsm_ctx *ctx, int result)
{
	struct ep_qe *qe = ctx->qe;

	if (++ctx->retries > INODE_MAX_RETRY) {
		ctrl_err(qe->ep, "tag %d VDI %"PRIx32" dsm: giving up "
			 "after %u inode refreshes: %s", qe->tag, qe->ns->vid,
			 INODE_MAX_RETRY, sd_strerror(result));
		uring_dsm_finish(ctx, sd_res_to_nvme_status(result));
		return;
	}
	if (result == SD_RES_INODE_INVALIDATED && sys->all_nodes_optimized) {
		refresh_inode_async(qe->ns);
		uring_dsm_finish(ctx, NVME_SC_CTRL_PATH_ERROR);
		return;
	}
	ctx->waiter.done = uring_dsm_refresh_done;
	refresh_inode_async_wait(qe->ns, &ctx->waiter);
}

static void uring_dsm_discard_done(struct request *req)
{
	struct uring_dsm_ctx *ctx = req->local_done_arg;
	struct ep_qe *qe = ctx->qe;
	uint32_t idx_end = ctx->step_end / SD_DATA_OBJ_SIZE;
	int result = req->rp.result;

	free(ctx->buf);
	ctx->buf = NULL;
	if (result == SD_RES_READONLY) {
		uring_dsm_finish(ctx, ns_readonly_status(qe->ns,
							 req->rq.obj.oid));
		return;
	}
	if (result != SD_RES_SUCCESS) {
		ctrl_err(qe->ep, "dsm: failed to write inode for "
			 "discarding idx %"PRIu32"-%"PRIu32": %s",
			 ctx->idx, idx_end, sd_strerror(result));
		uring_dsm_finish(ctx, sd_res_to_nvme_status(result));
		return;
	}
	/*
	 * Only clear the cached entries now that the write has succeeded,
	 * so that a failure leaves the cache matching the inode on disk.
	 */
	sd_mutex_lock(&qe->ns->inode_lock);
	/* idx_end is exclusive, sd_inode_set_vid_range()'s is not */
	sd_inode_set_vid_range(qe->ns->inode, ctx->idx, idx_end - 1, 0);
	sd_mutex_unlock(&qe->ns->inode_lock);

	uring_dsm_advance(ctx, ctx->step_end);
	uring_dsm_continue(ctx);
}

static void uring_dsm_index_done(struct request *req)
{
	struct uring_dsm_ctx *ctx = req->local_done_arg;
	struct ep_qe *qe = ctx->qe;
	int result = req->rp.result;

	if (result == SD_RES_INODE_INVALIDATED) {
		ctrl_info(qe->ep, "tag %d VDI %"PRIx32
			  " idx %"PRIx32" inode invalidated",
			  qe->tag, qe->ns->vid, ctx->idx);
		uring_dsm_refresh_and_retry(ctx, result);
		return;
	}
	if (result == SD_RES_READONLY) {
		uring_dsm_finish(ctx, ns_readonly_status(qe->ns,
							 req->rq.obj.oid));
		return;
	}
	if (result != SD_RES_SUCCESS) {
		/*
		 * The inode on disk still refers to the snapshot's object,
		 * and so does our cached copy: leave it alone.
		 */
		ctrl_err(qe->ep, "tag %d VDI %"PRIx32
			 " idx %"PRIx32" failed to update inode: %s",
			 qe->tag, qe->ns->vid, ctx->idx, sd_strerror(result));
		uring_dsm_finish(ctx, sd_res_to_nvme_status(result));
		return;
	}
	/* Only once confirmed, see uring_inode_write_done() */
	sd_mutex_lock(&qe->ns->inode_lock);
	sd_inode_set_vid(qe->ns->inode, ctx->idx, qe->ns->vid);
	sd_mutex_unlock(&qe->ns->inode_lock);

	uring_dsm_advance(ctx, ctx->step_end);
	uring_dsm_continue(ctx);
}

/* Point data_vdi_id[ctx->idx] at the object just created by zeroing */
static void uring_dsm_write_index(struct uring_dsm_ctx *ctx)
{
	struct nofuse_namespace *ns = ctx->qe->ns;

	ctx->step = DSM_ZERO_INDEX;
	ctx->vid_buf = ns->vid;
	sd_write_object_async(vid_to_vdi_oid(ns->vid), 0,
			      (char *)&ctx->vid_buf, sizeof(ctx->vid_buf),
			      offsetof(struct sd_inode, data_vdi_id[ctx->idx]),
			      false, SD_FLAG_CMD_TGT, uring_dsm_index_done, ctx);
}

static void uring_dsm_zero_done(struct request *req)
{
	struct uring_dsm_ctx *ctx = req->local_done_arg;
	struct ep_qe *qe = ctx->qe;
	int result = req->rp.result;

	free(ctx->buf);
	ctx->buf = NULL;
	if (result == SD_RES_INODE_INVALIDATED) {
		ctrl_info(qe->ep, "tag %d VDI %"PRIx32
			  " idx %"PRIx32" inode invalidated",
			  qe->tag, qe->ns->vid, ctx->idx);
		uring_dsm_refresh_and_retry(ctx, result);
		return;
	}
	if (result == SD_RES_NO_OBJ && req->rq.opcode == SD_OP_WRITE_OBJ) {
		/*
		 * Discarded through another node meanwhile, see
		 * uring_write_object_complete(): the refreshed inode will
		 * tell, and the retry then skips the object.
		 */
		ctrl_info(qe->ep, "tag %d VDI %"PRIx32
			  " idx %"PRIx32" object gone, refreshing",
			  qe->tag, qe->ns->vid, ctx->idx);
		uring_dsm_refresh_and_retry(ctx, result);
		return;
	}
	if (result == SD_RES_READONLY) {
		uring_dsm_finish(ctx, ns_readonly_status(qe->ns,
							 req->rq.obj.oid));
		return;
	}
	if (result != SD_RES_SUCCESS) {
		ctrl_err(qe->ep, "tag %d VDI %"PRIx32
			 " idx %"PRIx32" dsm: zeroing failed: %s",
			 qe->tag, qe->ns->vid, ctx->idx, sd_strerror(result));
		uring_dsm_finish(ctx, sd_res_to_nvme_status(result));
		return;
	}
	if (req->rq.opcode == SD_OP_CREATE_AND_WRITE_OBJ) {
		ctx->retries = 0;
		uring_dsm_write_index(ctx);
		return;
	}
	uring_dsm_advance(ctx, ctx->step_end);
	uring_dsm_continue(ctx);
}

static int uring_dsm_issue(struct uring_dsm_ctx *ctx)
{
	struct nofuse_namespace *ns = ctx->qe->ns;

	for (;;) {
		uint64_t seg_end;
		uint32_t idx, idx_end;

		if (ctx->pos == ctx->end && !uring_dsm_next_extent(ctx))
			return NVME_SC_SUCCESS;

		idx = ctx->pos / SD_DATA_OBJ_SIZE;
		if (ctx->pos % SD_DATA_OBJ_SIZE ||
		    ctx->end - ctx->pos < SD_DATA_OBJ_SIZE) {
			uint32_t inode_vid, data_vid;
			uint64_t old_oid = 0;
			bool create = false;

			/* A partial object: zero it, if it exists */
			seg_end = min(ctx->end,
				      (uint64_t)(idx + 1) * SD_DATA_OBJ_SIZE);
			sd_mutex_lock(&ns->inode_lock);
			inode_vid = ns->inode->header.vdi_id;
			data_vid = sd_inode_get_vid(ns->inode, idx);
			sd_mutex_unlock(&ns->inode_lock);
			if (!data_vid) {
				uring_dsm_advance(ctx, seg_end);
				continue;
			}
			if (data_vid != inode_vid) {
				create = true;
				old_oid = vid_to_data_oid(data_vid, idx);
			}
			ctx->step = DSM_ZERO;
			ctx->step_end = seg_end;
			ctx->idx = idx;
			ctx->buf = xzalloc(seg_end - ctx->pos);
			sd_write_object_async(vid_to_data_oid(inode_vid, idx),
					      old_oid, ctx->buf,
					      seg_end - ctx->pos,
					      ctx->pos % SD_DATA_OBJ_SIZE,
					      create, SD_FLAG_CMD_TGT,
					      uring_dsm_zero_done, ctx);
			return -EINPROGRESS;
		}

		/* Whole objects: discard those which still exist */
		idx_end = round_down(ctx->end, SD_DATA_OBJ_SIZE) /
			SD_DATA_OBJ_SIZE;
		seg_end = (uint64_t)idx_end * SD_DATA_OBJ_SIZE;
		sd_mutex_lock(&ns->inode_lock);
		for (; idx < idx_end; idx++)
			if (sd_inode_get_vid(ns->inode, idx))
				break;
		sd_mutex_unlock(&ns->inode_lock);
		if (idx == idx_end) {
			uring_dsm_advance(ctx, seg_end);
			continue;
		}
		/*
		 * Write from a buffer of our own, not from ns->inode, and
		 * have the gateway reclaim the dropped objects before
		 * completing the write: see ns_discard_objects().
		 */
		ctx->step = DSM_DISCARD;
		ctx->step_end = seg_end;
		ctx->idx = idx;
		ctx->buf = xcalloc(idx_end - idx, sizeof(uint32_t));
		sd_write_object_async(vid_to_vdi_oid(ns->vid), 0, ctx->buf,
				      (idx_end - idx) * sizeof(uint32_t),
				      offsetof(struct sd_inode,
					       data_vdi_id[idx]),
				      false, SD_FLAG_CMD_SYNC_RECLAIM,
				      uring_dsm_discard_done, ctx);
		return -EINPROGRESS;
	}
}

/*
 * Called once a Dataset Management command's range descriptors have
 * fully arrived (inline, or via R2T/H2CData). qe->data holds them until
 * the response has been sent, so the steps above may refer to them.
 */
static int uring_submit_dsm(struct nofuse_queue *ep, struct ep_qe *qe)
{
	int nr_ranges = qe->data_len / sizeof(struct nvme_dsm_range);
	struct uring_dsm_ctx *ctx;
	int ret;

	/* Validate everything first, so as not to act on half a command */
	ret = ns_check_dsm_ranges(ep, qe->ns, qe->data, nr_ranges);
	if (ret != NVME_SC_SUCCESS)
		return ret;

	ctx = xzalloc(sizeof(*ctx));
	ctx->qe = qe;
	ctx->range = qe->data;
	ctx->nr_ranges = nr_ranges;

	qe->async_status = NVME_SC_SUCCESS;
	refcount_set(&qe->async_pending, 1);
	ret = uring_dsm_issue(ctx);
	if (ret != -EINPROGRESS) {
		/* Nothing to do at all, so nothing in flight either */
		refcount_set(&qe->async_pending, 0);
		free(ctx);
	}
	return ret;
}

/*
 * Called from queue.c:queue_thread() (ep->pthread) once a queued
 * read/write has finished; res is qe->io_res (0 on success).
 */
static int uring_handle_qe(struct nofuse_queue *ep, struct ep_qe *qe, int res)
{
	int ret = NVME_SC_SUCCESS;
	int pending = refcount_read(&qe->async_pending);

	ctrl_info(ep, "tag %#x ccid %#x handle qe res %d pending %u res %x",
		  qe->tag, qe->ccid, res, pending, qe->async_status);

	if (res == -EINPROGRESS) {
		if (!qe->async_started) {
			qe->async_started = true;
			switch (qe->opcode) {
			case nvme_cmd_read:
				ret = uring_submit_read(ep, qe);
				break;
			case nvme_cmd_write:
				ret = uring_submit_write(ep, qe);
				break;
			case nvme_cmd_dsm:
				ret = uring_submit_dsm(ep, qe);
				break;
			case nvme_fabrics_command:
				if (qe->fctype == nvme_fabrics_type_auth_send)
					ret = handle_auth_send_data(ep, qe);
				else
					ret = NVME_SC_INVALID_OPCODE | NVME_SC_DNR;
				break;
			default:
				ret = NVME_SC_INVALID_OPCODE | NVME_SC_DNR;
				break;
			}
			if (ret == -EINPROGRESS)
				return -EINPROGRESS;
			qe->async_started = false;
			if (ret == NVME_SC_SUCCESS)
				goto out_write;

			qe->async_status = ret;
			goto out_rsp;
		}
		/*
		 * All of this command's sub-I/Os have completed. Clear this
		 * now, not just on the early-exit paths above: qe is a fixed,
		 * per-tag slot that gets reused for a brand new command once
		 * this response is sent, and async_started staying true would
		 * make uring_handle_qe() skip straight to this "already
		 * complete" branch for that *next* command -- checking this
		 * stale qe->async_status and acking it without ever calling
		 * uring_submit_read()/_write()/_dsm() at all.
		 */
		qe->async_started = false;
		if (qe->async_status != NVME_SC_SUCCESS)
			goto out_rsp;
	}
out_write:
	/*
	 * Reaching here means success: real failures already set status
	 * and jumped to out_rsp above. res itself is useless for this
	 * check -- see the async_started comment in nofuse.h, it's always
	 * -EINPROGRESS on both the kickoff and completion calls.
	 */
	if (qe->opcode == nvme_cmd_read) {
		/* rma_write() sends the data and releases the tag itself. */
		return ep->ops->rma_write(ep, qe, qe->data, qe->data_addr,
					  qe->data_len, qe->data_key,
					  qe->data_mr);
	}

out_rsp:
	memset(&qe->resp, 0, sizeof(qe->resp));
	set_response(&qe->resp, qe->ccid, qe->async_status);
	ret = ep->ops->send_rsp(ep, qe, &qe->resp);
	return ret;
}

static struct ns_ops uring_ops = {
	.ns_read = uring_submit_read,
	.ns_write = uring_submit_write,
	.ns_dsm = uring_submit_dsm,
	.ns_prep_read = uring_prep_read,
	.ns_handle_qe = uring_handle_qe,
};

struct ns_ops *uring_register_ops(void)
{
	return &uring_ops;
}
