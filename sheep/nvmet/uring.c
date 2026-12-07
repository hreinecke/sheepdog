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
	if (result != SD_RES_SUCCESS) {
		ctrl_err(qe->ep, "tag %d VDI oid %"PRIx64
			 " off %lu size %lu I/O error %s",
			 qe->tag, oid, off, len, sd_strerror(result));
		qe->async_status = NVME_SC_INTERNAL | NVME_SC_DNR;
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
	bool is_read;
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

	if (result != SD_RES_SUCCESS) {
		ctrl_err(qe->ep, "tag %d VDI %"PRIx32" inode refresh failed: %s",
			 qe->tag, qe->ns->vid, sd_strerror(result));
		qe->async_status = NVME_SC_INTERNAL | NVME_SC_DNR;
		free(ctx);
		if (refcount_dec(&qe->async_pending) == 0)
			uring_complete(qe->ep, qe);
		return;
	}

	if (ctx->is_read) {
		uint32_t data_vid;

		sd_mutex_lock(&qe->ns->inode_lock);
		data_vid = sd_inode_get_vid(qe->ns->inode, ctx->idx);
		sd_mutex_unlock(&qe->ns->inode_lock);
		if (data_vid) {
			uint64_t oid = vid_to_data_oid(data_vid, ctx->idx);

			sd_read_object_async(oid, ctx->data, ctx->len,
					     ctx->off, uring_io_done, qe);
		} else {
			memset(ctx->data, 0, ctx->len);
			if (refcount_dec(&qe->async_pending) == 0)
				uring_complete(qe->ep, qe);
		}
		free(ctx);
		return;
	}

	if (ctx->is_inode_write) {
		off_t inode_off = offsetof(struct sd_inode, data_vdi_id[ctx->idx]);

		qe->inode_vid_buf = qe->ns->vid;
		sd_write_object_async(vid_to_vdi_oid(qe->ns->vid), 0,
				      (char *)&qe->inode_vid_buf,
				      sizeof(qe->inode_vid_buf),
				      inode_off, false, qe->fua,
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
				      ctx->off, create, qe->fua,
				      uring_write_object_complete, qe);
	}
	free(ctx);
}

static void uring_refresh_and_retry(struct ep_qe *qe, uint64_t idx, off_t off,
				    char *data, size_t len, bool is_inode_write,
				    bool is_read)
{
	struct uring_refresh_ctx *ctx = xmalloc(sizeof(*ctx));

	ctx->waiter.done = uring_refresh_done;
	ctx->qe = qe;
	ctx->idx = idx;
	ctx->off = off;
	ctx->data = data;
	ctx->len = len;
	ctx->is_inode_write = is_inode_write;
	ctx->is_read = is_read;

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
		uring_refresh_and_retry(qe, idx, 0, NULL, 0, true, false);
		return;
	}
	/*
	 * Only the cache update for a *confirmed* inode-index write landing
	 * here, not an optimistic one made back when the data write first
	 * succeeded: this cache (qe->ns->inode) is shared by every qe on
	 * this namespace, and a concurrent chunk's invalidation refresh
	 * (refresh_inode_done() in nofuse.c) overwrites the whole
	 * data_vdi_id[] prefix from the server's view under the same
	 * inode_lock. If we'd set
	 * this idx's ownership here before the server actually durably
	 * recorded it, such a refresh landing in the gap could silently
	 * revert it back to unowned -- the index write below would still
	 * succeed, but the in-memory cache would disagree with disk, and a
	 * later read on this node would see stale/zeroed data instead of
	 * what was just written (observed as mkfs.xfs CRC errors with the
	 * io_uring backend; sheep/nvmet/vdi.c's synchronous equivalent
	 * doesn't have this window because it holds inode_lock across the
	 * whole optimistic-set+confirm+rollback sequence, which this async
	 * code can't do since the confirmation is a separate callback).
	 */
	sd_mutex_lock(&qe->ns->inode_lock);
	sd_inode_set_vid(qe->ns->inode, idx,
			req->rp.result == SD_RES_SUCCESS ? qe->ns->vid : 0);
	sd_mutex_unlock(&qe->ns->inode_lock);
	if (req->rp.result != SD_RES_SUCCESS) {
		ctrl_err(qe->ep, "tag %d VDI %"PRIx32
			 " idx %"PRIx64" failed to update inode: %s",
			 qe->tag, qe->ns->vid, idx,
			 sd_strerror(req->rp.result));
		qe->async_status = NVME_SC_INTERNAL | NVME_SC_DNR;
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
					req->data, req->data_length, false,
					false);
		return;
	}
	if (req->rp.result != SD_RES_SUCCESS) {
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
				      inode_off, false, qe->fua,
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
				      off, create, qe->fua,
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
	 * One reference per chunk, plus one held by this loop: chunks
	 * completed synchronously below (sparse, or failed with a path
	 * error) just drop theirs, and the loop's own reference keeps the
	 * asynchronous ones from completing the command before every
	 * chunk has been accounted for. Only once nothing is in flight
	 * may we return a final status -- the caller then sends the
	 * response and releases the tag, freeing qe->data.
	 */
	refcount_set(&qe->async_pending,
		     (pos + data_len - 1) / SD_DATA_OBJ_SIZE -
		     pos / SD_DATA_OBJ_SIZE + 2);
	qe->async_status = NVME_SC_SUCCESS;

	while (data_len) {
		uint32_t idx = pos / SD_DATA_OBJ_SIZE;
		off_t off = pos % SD_DATA_OBJ_SIZE;
		size_t len = min(data_len, SD_DATA_OBJ_SIZE - off);
		uint64_t oid;
		uint32_t data_vid;

		sd_mutex_lock(&qe->ns->inode_lock);
		data_vid = sd_inode_get_vid(qe->ns->inode, idx);
		sd_mutex_unlock(&qe->ns->inode_lock);
		if (data_vid) {
			oid = vid_to_data_oid(data_vid, idx);
			sd_read_object_async(oid, (char *)data, len,
					     off, uring_io_done, qe);
		} else if (is_refresh_required(qe->ns->vid)) {
			/*
			 * Our cached inode is known stale (we're marked
			 * invalidated): idx might actually have been created
			 * since we last synced, so trusting "unowned" here
			 * could hand back zeros for data that really exists.
			 * Refresh and recheck before deciding. Reads that
			 * aren't marked stale skip this (common sparse-read
			 * fast path, no round trip) since in that case our
			 * cache genuinely has no reason to be wrong.
			 */
			if (sys->all_nodes_optimized) {
				refresh_inode_async(qe->ns);
				uatomic_cmpxchg(&qe->async_status,
						NVME_SC_SUCCESS,
						NVME_SC_CTRL_PATH_ERROR);
				refcount_dec(&qe->async_pending);
			} else {
				uring_refresh_and_retry(qe, idx, off,
							(char *)data, len,
							false, true);
			}
		} else {
			memset(data, 0, len);
			refcount_dec(&qe->async_pending);
		}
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
 * Called once a Dataset Management command's range descriptors have
 * fully arrived via R2T/H2CData (qe->ns_write, set by handle_dsm()).
 *
 * A range only ever gets discarded if it covers one or more whole
 * sheepdog data objects -- sheepdog has no way to punch a hole inside
 * an object, and a VDI already reads unwritten objects as zero
 * (uring_io_done()), so removing a fully-covered object is exactly
 * equivalent to (and cheaper than) actually writing zeroes over it.
 * Any partial object at either end of a range is left untouched:
 * discard is advisory, so silently keeping that data is always a
 * valid response.
 */
static int uring_submit_dsm(struct nofuse_queue *ep, struct ep_qe *qe)
{
	struct nvme_dsm_range *range = qe->data;
	int nr_ranges = qe->data_len / sizeof(*range);
	int i, ret;

	for (i = 0; i < nr_ranges; i++) {
		uint64_t slba = le64toh(range[i].slba);
		uint32_t nlb = le32toh(range[i].nlb);
		uint64_t nsze = (uint64_t)qe->ns->size / qe->ns->blksize;
		size_t start = slba * qe->ns->blksize;
		size_t end = start + (uint64_t)nlb * qe->ns->blksize;
		uint32_t idx = round_up(start, SD_DATA_OBJ_SIZE) / SD_DATA_OBJ_SIZE;
		uint32_t idx_end = round_down(end, SD_DATA_OBJ_SIZE) / SD_DATA_OBJ_SIZE;
		uint32_t nr_idx;
		off_t inode_off;

		if (slba > nsze || nlb > nsze - slba) {
			ctrl_err(ep, "dsm: slba %"PRIu64" nlb %u out of range",
				 slba, nlb);
			return NVME_SC_LBA_RANGE | NVME_SC_DNR;
		}
		/*
		 * A range within a single object has idx > idx_end; a
		 * negative count would write -4 bytes into the inode.
		 */
		if (idx >= idx_end)
			continue;

		/* Clean the entire range in the inode */
		sd_mutex_lock(&qe->ns->inode_lock);
		for (; idx < idx_end; idx++) {
			uint32_t data_vid = sd_inode_get_vid(qe->ns->inode, idx);
			if (data_vid)
				break;
		}
		if (idx == idx_end) {
			sd_mutex_unlock(&qe->ns->inode_lock);
			continue;
		}
		nr_idx = idx_end - idx;
		/* idx_end is exclusive, sd_inode_set_vid_range()'s is not */
		ret = sd_inode_set_vid_range(qe->ns->inode, idx, idx_end - 1, 0);
		if (ret == SD_RES_SUCCESS) {
			inode_off = offsetof(struct sd_inode, data_vdi_id[idx]);
			ret = sd_write_object(vid_to_vdi_oid(qe->ns->vid),
					      (char *)qe->ns->inode + inode_off,
					      nr_idx * sizeof(uint32_t),
					      inode_off, false);
		}
		sd_mutex_unlock(&qe->ns->inode_lock);
		if (ret != SD_RES_SUCCESS) {
			ctrl_err(ep, "dsm: failed to write inode for "
				 "discarding idx %"PRIu32"-%"PRIu32": %s",
				 idx, idx_end, sd_strerror(ret));
			return NVME_SC_INTERNAL | NVME_SC_DNR;
		}
		for (; idx < idx_end; idx++) {
			uint64_t oid = vid_to_data_oid(qe->ns->vid, idx);

			ret = sd_remove_object(oid);
			if (ret != SD_RES_SUCCESS && ret != SD_RES_NO_OBJ) {
				ctrl_err(ep, "dsm: failed to remove object %016"PRIx64": %s",
					 oid, sd_strerror(ret));
				return NVME_SC_INTERNAL | NVME_SC_DNR;
			}
		}
	}
	return NVME_SC_SUCCESS;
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
