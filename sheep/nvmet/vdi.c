/* SPDX-License-Identifier: DUAL GPL-2.0/BSD */
/*
 * vdi.c
 * synchronous VDI backend for NVMe-oF userspace emulation.
 *
 * Copyright (c) 2026 Hannes Reinecke <hare@suse.de>
 */

#include <stdio.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <pthread.h>

#include "sheep_priv.h"
#include "nofuse.h"
#include "nvme.h"
#include "ops.h"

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
 * See sheep/nvmet/uring.c's async equivalent of this dance.
 */
static int vdi_refresh_inode(struct nofuse_namespace *ns)
{
	size_t refresh_len = data_vid_offset(SD_INODE_DATA_INDEX);
	char *buf = xmalloc(refresh_len);
	int ret;

	/*
	 * No SD_FLAG_CMD_TGT: this read must go through even while we're
	 * marked invalidated (that's the whole point), and
	 * is_inode_refresh_req() doesn't require the flag to run
	 * validate_myself() on success.
	 */
	ret = sd_read_object(vid_to_vdi_oid(ns->vid), buf, refresh_len, 0);
	if (ret == SD_RES_SUCCESS) {
		sd_mutex_lock(&ns->inode_lock);
		memcpy(ns->inode, buf, ns_inode_len((struct sd_inode *)buf));
		sd_mutex_unlock(&ns->inode_lock);
	}
	free(buf);
	return ret;
}

/*
 * Write 'data_len' bytes at byte offset 'pos' of 'ns' synchronously,
 * creating (or copying on write) data objects as needed. 'tag' is only
 * for messages. Returns an NVMe status.
 */
static int ns_write_sync(struct nofuse_queue *ep, struct nofuse_namespace *ns,
			 int tag, uint8_t *data, size_t data_len, off_t pos)
{
	int ret;

	while (data_len) {
		uint64_t idx = pos / SD_DATA_OBJ_SIZE;
		off_t off = pos % SD_DATA_OBJ_SIZE;
		size_t len = min(data_len, SD_DATA_OBJ_SIZE - off);
		uint64_t oid, old_oid;
		uint32_t inode_vid, data_vid;
		bool create, is_writeable;
		int retry;

		for (retry = 0; retry < INODE_MAX_RETRY; retry++) {
			old_oid = 0;
			create = false;

			/* see queue_quiescing() */
			if (retry && queue_quiescing(ep))
				return NVME_SC_CTRL_PATH_ERROR;

			sd_mutex_lock(&ns->inode_lock);
			inode_vid = ns->inode->header.vdi_id;
			data_vid = sd_inode_get_vid(ns->inode, idx);
			is_writeable = (inode_vid == data_vid);
			sd_mutex_unlock(&ns->inode_lock);
			if (!data_vid)
				create = true;
			else if (!is_writeable) {
				create = true;
				old_oid = vid_to_data_oid(data_vid, idx);
			}
			oid = vid_to_data_oid(ns->vid, idx);
			ret = sd_write_object_tgt(oid, old_oid, (char *)data,
						  len, off, create);
			if (ret == SD_RES_NO_OBJ && !create) {
				/*
				 * Discarded through another node, which
				 * cleared the entry before removing the
				 * object, but our invalidation may not have
				 * arrived yet: the cache is stale.
				 */
				ctrl_info(ep, "tag %d VDI %"PRIx32" idx %"PRIx64
					  " object gone, refreshing",
					  tag, ns->vid, idx);
				ret = vdi_refresh_inode(ns);
				if (ret != SD_RES_SUCCESS)
					break;
				ret = SD_RES_NO_OBJ;
				continue;
			}
			if (ret != SD_RES_INODE_INVALIDATED)
				break;
			if (sys->all_nodes_optimized) {
				refresh_inode_async(ns);
				return NVME_SC_CTRL_PATH_ERROR;
			}
			ctrl_info(ep, "tag %d VDI %"PRIx32" idx %"PRIx64
				  " inode invalidated",
				  tag, ns->vid, idx);
			ret = vdi_refresh_inode(ns);
			if (ret != SD_RES_SUCCESS)
				break;
		}
		/* the VDI has become a snapshot, see ns_readonly_status() */
		if (ret == SD_RES_READONLY)
			return ns_readonly_status(ns, oid);
		if (ret != SD_RES_SUCCESS) {
			if (sd_res_log_err(ret))
				ctrl_err(ep, "tag %d VDI oid %"PRIx64
					 " off %lu size %lu write error %s",
					 tag, oid, off, len, sd_strerror(ret));
			return sd_res_to_nvme_status(ret);
		}
		if (create) {
			sd_mutex_lock(&ns->inode_lock);
			sd_inode_set_vid(ns->inode, idx, inode_vid);
			sd_mutex_unlock(&ns->inode_lock);
			for (retry = 0; retry < INODE_MAX_RETRY; retry++) {
				/* see queue_quiescing() */
				if (retry && queue_quiescing(ep))
					return NVME_SC_CTRL_PATH_ERROR;
				ret = sd_inode_write_vid(ns->inode, idx,
							 ns->vid,
							 ns->vid,
							 SD_FLAG_CMD_TGT,
							 false, false);
				if (ret != SD_RES_INODE_INVALIDATED)
					break;
				ctrl_info(ep, "tag %d VDI %"PRIx32
					  " idx %"PRIx64" inode invalidated",
					  tag, ns->vid, idx);
				if (sys->all_nodes_optimized) {
					refresh_inode_async(ns);
					return NVME_SC_CTRL_PATH_ERROR;
				}
				ret = vdi_refresh_inode(ns);
				if (ret != SD_RES_SUCCESS)
					break;
			}
			if (ret != SD_RES_SUCCESS) {
				sd_mutex_lock(&ns->inode_lock);
				sd_inode_set_vid(ns->inode, idx, 0);
				sd_mutex_unlock(&ns->inode_lock);
				if (ret == SD_RES_READONLY) {
					/*
					 * ns->inode may already be the new
					 * working VDI's, so the entry cleared
					 * above may be valid: read it again.
					 */
					refresh_inode_async(ns);
					return ns_readonly_status(ns,
						vid_to_vdi_oid(inode_vid));
				}
				ctrl_err(ep, "tag %d VDI %"PRIx32
					 " idx %"PRIx64" failed to update inode: %s",
					 tag, ns->vid, idx,
					 sd_strerror(ret));
				return sd_res_to_nvme_status(ret);
			}
		}

		data += len;
		pos += len;
		data_len -= len;
	}
	return NVME_SC_SUCCESS;
}

static int vdi_submit_write(struct nofuse_queue *ep, struct ep_qe *qe)
{
	return ns_write_sync(ep, qe->ns, qe->tag, qe->data, qe->data_len,
			     qe->data_pos);
}

/* Like sd_read_object(), but quietly, as SD_RES_NO_OBJ isn't an error here */
static int vdi_read_object(uint64_t oid, char *data, unsigned int len,
			   uint64_t offset)
{
	struct sd_req hdr;

	sd_init_req(&hdr, SD_OP_READ_OBJ);
	hdr.data_length = len;
	hdr.obj.oid = oid;
	hdr.obj.offset = offset;

	return exec_local_req(&hdr, data);
}

static int vdi_submit_read(struct nofuse_queue *ep, struct ep_qe *qe)
{
	uint8_t *data = qe->data;
	size_t data_len = qe->data_len;
	off_t pos = qe->data_pos;
	int ret;

	while (data_len) {
		unsigned int idx = pos / SD_DATA_OBJ_SIZE;
		off_t off = pos % SD_DATA_OBJ_SIZE;
		size_t len = min(data_len, SD_DATA_OBJ_SIZE - off);
		uint32_t inode_vid, data_vid;
		uint64_t oid;

		/*
		 * Our own data object first, whatever our cached inode
		 * says, then the one of the parent of a clone it refers to,
		 * if any -- see uring_read_own_done() in uring.c for why.
		 */
		sd_mutex_lock(&qe->ns->inode_lock);
		inode_vid = qe->ns->inode->header.vdi_id;
		sd_mutex_unlock(&qe->ns->inode_lock);
		oid = vid_to_data_oid(inode_vid, idx);
		ret = vdi_read_object(oid, (char *)data, len, off);
		if (ret == SD_RES_NO_OBJ) {
			sd_mutex_lock(&qe->ns->inode_lock);
			data_vid = sd_inode_get_vid(qe->ns->inode, idx);
			sd_mutex_unlock(&qe->ns->inode_lock);
			if (data_vid && data_vid != inode_vid) {
				oid = vid_to_data_oid(data_vid, idx);
				ret = vdi_read_object(oid, (char *)data, len,
						      off);
			}
		}
		if (ret == SD_RES_NO_OBJ) {
			memset(data, 0, len);
			ret = SD_RES_SUCCESS;
		}
		if (ret != SD_RES_SUCCESS) {
			if (sd_res_log_err(ret))
				ctrl_err(ep, "tag %d VDI oid %"PRIx64
					 " off %lu size %lu read error %s",
					 qe->tag, oid, off, len, sd_strerror(ret));
			return sd_res_to_nvme_status(ret);
		}
		data += len;
		pos += len;
		data_len -= len;
	}
	return NVME_SC_SUCCESS;
}

static int vdi_prep_read(struct nofuse_queue *ep, struct ep_qe *qe)
{
	return ep->ops->prep_rma_read(ep, qe->tag);
}

/*
 * Discard the data objects idx_start .. idx_end - 1 of namespace 'ns' for
 * Dataset Management: clear their data_vdi_id[] entries in the VDI inode
 * and remove the objects. Returns an NVMe status.
 *
 * This blocks on cluster requests, which need the sheepdog main thread
 * for their dispatch (and possibly their completion), so ns->inode_lock
 * must not be held across them: request completion callbacks take that
 * lock too, and they may run on the main thread -- which would then wait
 * for us while we wait for it.
 */
static int ns_discard_objects(struct nofuse_queue *ep,
			      struct nofuse_namespace *ns,
			      uint32_t idx_start, uint32_t idx_end)
{
	uint32_t idx = idx_start, nr_idx, *zeroes;
	off_t inode_off;
	int ret;

	sd_mutex_lock(&ns->inode_lock);
	for (; idx < idx_end; idx++)
		if (sd_inode_get_vid(ns->inode, idx))
			break;
	sd_mutex_unlock(&ns->inode_lock);
	if (idx == idx_end)
		return NVME_SC_SUCCESS;

	/*
	 * Write from a buffer of our own, not from ns->inode: without the
	 * lock held other commands may update the cached entries while the
	 * write is in flight. And only clear the cached entries once the
	 * write has succeeded, so that a failure leaves the cache matching
	 * the inode on disk (see also uring_inode_write_done()).
	 *
	 * The gateway drops the references of the overwritten entries, and
	 * so removes the objects (or, for entries still shared with a
	 * snapshot, just our reference to them). Have it do so before the
	 * write returns: done in the background, as it is by default, a
	 * removal may hit only after the host has written to these blocks
	 * again, and so delete the object just created for that write.
	 */
	nr_idx = idx_end - idx;
	zeroes = xcalloc(nr_idx, sizeof(*zeroes));
	inode_off = offsetof(struct sd_inode, data_vdi_id[idx]);
	ret = sd_write_object_sync_reclaim(vid_to_vdi_oid(ns->vid),
					   (char *)zeroes,
					   nr_idx * sizeof(*zeroes), inode_off);
	free(zeroes);
	/* the VDI has become a snapshot, see ns_readonly_status() */
	if (ret == SD_RES_READONLY)
		return ns_readonly_status(ns, vid_to_vdi_oid(ns->vid));
	if (ret != SD_RES_SUCCESS) {
		ctrl_err(ep, "dsm: failed to write inode for "
			 "discarding idx %"PRIu32"-%"PRIu32": %s",
			 idx, idx_end, sd_strerror(ret));
		return sd_res_to_nvme_status(ret);
	}

	sd_mutex_lock(&ns->inode_lock);
	/* idx_end is exclusive, sd_inode_set_vid_range()'s is not */
	sd_inode_set_vid_range(ns->inode, idx, idx_end - 1, 0);
	sd_mutex_unlock(&ns->inode_lock);
	return NVME_SC_SUCCESS;
}

/*
 * Zero bytes [start, end) of 'ns', which lie within a single data object.
 * Nothing to do if the object doesn't exist, as it reads as zero anyway.
 */
static int ns_zero_partial(struct nofuse_queue *ep,
			   struct nofuse_namespace *ns,
			   uint64_t start, uint64_t end)
{
	uint32_t data_vid;
	uint8_t *zeroes;
	int ret;

	sd_mutex_lock(&ns->inode_lock);
	data_vid = sd_inode_get_vid(ns->inode, start / SD_DATA_OBJ_SIZE);
	sd_mutex_unlock(&ns->inode_lock);
	if (!data_vid)
		return NVME_SC_SUCCESS;

	zeroes = xcalloc(1, end - start);
	ret = ns_write_sync(ep, ns, -1, zeroes, end - start, start);
	free(zeroes);
	return ret;
}

/*
 * Deallocate bytes [start, end) of 'ns': discard the data objects covered
 * completely, and zero the partial ones at either end, as we advertise
 * deallocated blocks to read as zero (DLFEAT, see handle_identify_ns()).
 */
static int ns_discard_extent(struct nofuse_queue *ep,
			     struct nofuse_namespace *ns,
			     uint64_t start, uint64_t end)
{
	uint64_t head_end = min(end, round_up(start, SD_DATA_OBJ_SIZE));
	uint64_t tail_start = max(head_end, round_down(end, SD_DATA_OBJ_SIZE));
	uint32_t idx = head_end / SD_DATA_OBJ_SIZE;
	uint32_t idx_end = tail_start / SD_DATA_OBJ_SIZE;
	int ret;

	if (start < head_end) {
		ret = ns_zero_partial(ep, ns, start, head_end);
		if (ret != NVME_SC_SUCCESS)
			return ret;
	}
	if (idx < idx_end) {
		ret = ns_discard_objects(ep, ns, idx, idx_end);
		if (ret != NVME_SC_SUCCESS)
			return ret;
	}
	if (tail_start < end)
		return ns_zero_partial(ep, ns, tail_start, end);
	return NVME_SC_SUCCESS;
}

/*
 * User Data Erase of a Format NVM command (see handle_format()): deallocate
 * all of 'ns', as deallocated blocks read as zero.  In pieces, so as not
 * to have a single request drop the references of millions of objects.
 * Blocks, so only to be called from a worker thread.  Returns an NVMe
 * status.
 */
#define ERASE_CHUNK_SIZE	((uint64_t)DSM_MAX_OBJECTS * SD_DATA_OBJ_SIZE)

int ns_erase(struct nofuse_queue *ep, struct nofuse_namespace *ns)
{
	uint64_t start, size = ns->size;
	int ret;

	for (start = 0; start < size; start += ERASE_CHUNK_SIZE) {
		ret = ns_discard_extent(ep, ns, start,
					min(size, start + ERASE_CHUNK_SIZE));
		if (ret != NVME_SC_SUCCESS)
			return ret;
	}
	return NVME_SC_SUCCESS;
}

/*
 * Check the 'nr_ranges' range descriptors of a Dataset Management command
 * against the size of 'ns'. Returns an NVMe status.
 */
int ns_check_dsm_ranges(struct nofuse_queue *ep, struct nofuse_namespace *ns,
			const struct nvme_dsm_range *range, int nr_ranges)
{
	uint64_t nsze = (uint64_t)ns->size / ns->blksize;
	int i;

	for (i = 0; i < nr_ranges; i++) {
		uint64_t slba = le64toh(range[i].slba);
		uint32_t nlb = le32toh(range[i].nlb);

		if (slba > nsze || nlb > nsze - slba) {
			ctrl_err(ep, "dsm: slba %"PRIu64" nlb %u out of range",
				 slba, nlb);
			return NVME_SC_LBA_RANGE | NVME_SC_DNR;
		}
	}
	return NVME_SC_SUCCESS;
}

/*
 * Dataset Management (deallocate) for the 'nr_ranges' range descriptors
 * of a command, for the synchronous namespace backend (uring.c has an
 * asynchronous implementation of the same, uring_submit_dsm()).
 * Returns an NVMe status.
 *
 * Data objects which are covered completely get removed: a VDI reads
 * missing objects as zero, so that is equivalent to (and much cheaper
 * than) writing zeroes over them. Sheepdog has no way to punch a hole
 * inside an object, though, so the partial objects at either end get
 * zeroes written over the range instead: we advertise deallocated blocks
 * to read as zero (DLFEAT). Rejecting unaligned ranges is no option: the
 * spec doesn't allow it, and the host would see I/O errors.
 *
 * Hosts don't necessarily align ranges to objects, whatever NPDG/NPDA say:
 * Linux, for one, ignores those, uses the logical block size as discard
 * granularity, and splits a large discard into pieces of DMRSL at
 * arbitrary block boundaries (see handle_identify_ctrl_nvm()). So
 * coalesce adjacent ranges first -- such pieces often arrive merged into
 * one command -- lest an object split across two of them gets zeroed in
 * two halves instead of removed.
 */
int ns_discard_ranges(struct nofuse_queue *ep, struct nofuse_namespace *ns,
		      const struct nvme_dsm_range *range, int nr_ranges)
{
	uint64_t start = 0, end = 0;
	int i, ret;

	/* Validate everything first, so as not to act on half a command */
	ret = ns_check_dsm_ranges(ep, ns, range, nr_ranges);
	if (ret != NVME_SC_SUCCESS)
		return ret;

	for (i = 0; i < nr_ranges; i++) {
		uint64_t s = le64toh(range[i].slba) * ns->blksize;
		uint64_t e = s + (uint64_t)le32toh(range[i].nlb) * ns->blksize;

		if (s == e)
			continue;
		if (start != end && s == end) {
			end = e;
			continue;
		}
		ret = ns_discard_extent(ep, ns, start, end);
		if (ret != NVME_SC_SUCCESS)
			return ret;
		start = s;
		end = e;
	}
	return ns_discard_extent(ep, ns, start, end);
}

/* Dataset Management: see ns_discard_ranges() */
static int vdi_submit_dsm(struct nofuse_queue *ep, struct ep_qe *qe)
{
	return ns_discard_ranges(ep, qe->ns, qe->data,
				 qe->data_len / sizeof(struct nvme_dsm_range));
}

/*
 * res == -EINPROGRESS means "not started yet, run it now" (handle_read()/
 * handle_write()/handle_dsm() in nvmeof.c and tcp_handle_h2c_data() in
 * tcp.c use this to kick off the actual I/O once a command's data --
 * inline, or received via H2CData -- is ready). Any other value is a
 * real completion result from elsewhere. Either way, on success this
 * function is the one place responsible for actually telling the host:
 * rma_write() for a read's data, or a response PDU for a write/dsm.
 */
static int vdi_handle_qe(struct nofuse_queue *ep, struct ep_qe *qe, int res)
{
	int status = 0, ret;

        ctrl_info(ep, "tag %#x ccid %#x handle qe res %d",
                  qe->tag, qe->ccid, res);
        if (qe->opcode != nvme_cmd_write &&
            qe->opcode != nvme_cmd_read &&
	    qe->opcode != nvme_cmd_dsm) {
                ctrl_err(ep, "tag %#x unhandled opcode %d",
                         qe->tag, qe->opcode);
                status = NVME_SC_INVALID_OPCODE | NVME_SC_DNR;
                goto out_rsp;
        }
	if (res == -EINPROGRESS) {
		ctrl_info(ep, "tag %#x retry", qe->tag);
		switch (qe->opcode) {
		case nvme_cmd_read:
                        status = vdi_submit_read(ep, qe);
			break;
		case nvme_cmd_write:
                        status = vdi_submit_write(ep, qe);
			break;
		case nvme_cmd_dsm:
			status = vdi_submit_dsm(ep, qe);
			break;
		}
                if (status != NVME_SC_SUCCESS)
                        goto out_rsp;
	} else if (res < 0) {
		return res;
	}
        if (qe->opcode == nvme_cmd_read) {
		ctrl_info(ep, "tag %#x ccid %#x write %lu bytes payload",
			  qe->tag, qe->ccid, qe->data_len);
		return ep->ops->rma_write(ep, qe, qe->data, qe->data_addr,
					  qe->data_len, qe->data_key,
					  qe->data_mr);
	}
out_rsp:
        memset(&qe->resp, 0, sizeof(qe->resp));
        set_response(&qe->resp, qe->ccid, status);
        ret = ep->ops->send_rsp(ep, qe, &qe->resp);
        return ret;
}

static struct ns_ops vdi_ops = {
	.ns_read = vdi_submit_read,
	.ns_write = vdi_submit_write,
	.ns_prep_read = vdi_prep_read,
	.ns_dsm = vdi_submit_dsm,
	.ns_handle_qe = vdi_handle_qe,
};

struct ns_ops *vdi_register_ops(void)
{
	return &vdi_ops;
}
