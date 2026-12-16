/*
 * Copyright (C) 2009-2011 Nippon Telegraph and Telephone Corporation.
 * Copyright (C) 2012-2013 Taobao Inc.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#include "sheep_priv.h"

#ifdef HAVE_RDMA
#include "rdma.h"
#endif

static inline void gateway_init_fwd_hdr(struct sd_req *fwd, struct sd_req *hdr)
{
	memcpy(fwd, hdr, sizeof(*fwd));
	fwd->opcode = gateway_to_peer_opcode(hdr->opcode);
	fwd->proto_ver = SD_SHEEP_PROTO_VER;
}

struct req_iter {
	uint8_t *buf;
	uint32_t wlen;
	uint32_t dlen;
	uint64_t off;
};

static struct req_iter *prepare_replication_requests(struct request *req,
						     int *nr)
{
	int nr_copies = get_req_copy_number(req);
	void *data = req->data;
	uint32_t len = req->rq.data_length;
	uint64_t off = req->rq.obj.offset;
	struct req_iter *reqs;

	sd_debug("%016"PRIx64, req->rq.obj.oid);

	reqs = zalloc(sizeof(*reqs) * nr_copies);
	if(unlikely(!reqs))
		return NULL;

	*nr = nr_copies;
	for (int i = 0; i < nr_copies; i++) {
		reqs[i].buf = data;
		reqs[i].dlen = len;
		reqs[i].off = off;
		reqs[i].wlen = len;
	}
	return reqs;
}

/*
 * Make sure we don't overwrite the existing data for misaligned write
 *
 * If either offset or length of request isn't aligned to
 * SD_EC_DATA_STRIPE_SIZE, we have to read the unaligned blocks before write.
 * This kind of write amplification indeed slow down the write operation with
 * extra read overhead.
 */
static void *init_erasure_buffer(struct request *req, int buf_len)
{
	char *buf;
	uint32_t len = req->rq.data_length;
	uint64_t off = req->rq.obj.offset;
	uint64_t oid = req->rq.obj.oid;
	int opcode = req->rq.opcode;
	struct sd_req hdr;
	uint64_t head = round_down(off, SD_EC_DATA_STRIPE_SIZE);
	uint64_t tail = round_down(off + len, SD_EC_DATA_STRIPE_SIZE);
	int ret;

	ret = posix_memalign((void **)&buf, getpagesize(), buf_len);
	if(unlikely(ret))
		return NULL;
	memset(buf, 0, buf_len);

	if (opcode != SD_OP_WRITE_OBJ)
		goto out;

	if (off % SD_EC_DATA_STRIPE_SIZE) {
		/* Read head */
		sd_init_req(&hdr, SD_OP_READ_OBJ);
		hdr.obj.oid = oid;
		hdr.data_length = SD_EC_DATA_STRIPE_SIZE;
		hdr.obj.offset = head;
		ret = exec_local_req(&hdr, buf);
		if (ret != SD_RES_SUCCESS) {
			free(buf);
			return NULL;
		}
	}

	if ((len + off) % SD_EC_DATA_STRIPE_SIZE && tail - head > 0) {
		/* Read tail */
		sd_init_req(&hdr, SD_OP_READ_OBJ);
		hdr.obj.oid = oid;
		hdr.data_length = SD_EC_DATA_STRIPE_SIZE;
		hdr.obj.offset = tail;
		ret = exec_local_req(&hdr, buf + tail - head);
		if (ret != SD_RES_SUCCESS) {
			free(buf);
			return NULL;
		}
	}
out:
	memcpy(buf + off % SD_EC_DATA_STRIPE_SIZE, req->data, len);
	return buf;
}

/*
 * We spread data strips of req along with its parity strips onto replica for
 * write operation. For read we only need to prepare data strip buffers.
 */
static struct req_iter *prepare_erasure_requests(struct request *req, int *nr)
{
	uint32_t len = req->rq.data_length;
	uint64_t off = req->rq.obj.offset;
	int opcode = req->rq.opcode;
	int start = off / SD_EC_DATA_STRIPE_SIZE;
	int end = DIV_ROUND_UP(off + len, SD_EC_DATA_STRIPE_SIZE), i, j;
	int nr_stripe = end - start;
	struct fec *ctx;
	int strip_size, nr_to_send;
	struct req_iter *reqs;
	char *p, *buf = NULL;
	uint8_t policy = req->rq.obj.copy_policy ?:
		get_vdi_copy_policy(oid_to_vid(req->rq.obj.oid));
	int ed = 0, ep = 0, edp;

	edp = ec_policy_to_dp(policy, &ed, &ep);
	ctx = ec_init(ed, edp);
	*nr = nr_to_send = (opcode == SD_OP_READ_OBJ) ? ed : edp;
	strip_size = SD_EC_DATA_STRIPE_SIZE / ed;
	reqs = zalloc(sizeof(*reqs) * nr_to_send);
	if(unlikely(!reqs))
		goto out;

	sd_debug("start %d, end %d, send %d, off %"PRIu64 ", len %"PRIu32,
		 start, end, nr_to_send, off, len);

	for (i = 0; i < nr_to_send; i++) {
		int l = strip_size * nr_stripe;

		reqs[i].buf = malloc(l);
		if (!reqs[i].buf) {
			sd_err("failed to init request buffer %016"PRIx64,
			       req->rq.obj.oid);
			for(j = 0; j < i; j++)
				free(reqs[j].buf);
			free(reqs);
			reqs = NULL;
			goto out;
		}
		reqs[i].dlen = l;
		reqs[i].off = start * strip_size;
		switch (opcode) {
		case SD_OP_CREATE_AND_WRITE_OBJ:
		case SD_OP_WRITE_OBJ:
			reqs[i].wlen = l;
			break;
		default:
			break;
		}
	}

	if (opcode != SD_OP_WRITE_OBJ && opcode != SD_OP_CREATE_AND_WRITE_OBJ)
		goto out; /* Read and remove operation */

	p = buf = init_erasure_buffer(req, SD_EC_DATA_STRIPE_SIZE * nr_stripe);
	if (!buf) {
		sd_err("failed to init erasure buffer %016"PRIx64,
		       req->rq.obj.oid);
		for (i = 0; i < nr_to_send; i++)
			free(reqs[i].buf);
		free(reqs);
		reqs = NULL;
		goto out;
	}
	for (i = 0; i < nr_stripe; i++) {
		const uint8_t *ds[ed];
		uint8_t *ps[ep];

		for (j = 0; j < ed; j++)
			ds[j] = reqs[j].buf + strip_size * i;

		for (j = 0; j < ep; j++)
			ps[j] = reqs[ed + j].buf + strip_size * i;

		for (j = 0; j < ed; j++)
			memcpy((uint8_t *)ds[j], p + j * strip_size,
			       strip_size);
		ec_encode(ctx, ds, ps);
		p += SD_EC_DATA_STRIPE_SIZE;
	}
out:
	ec_destroy(ctx);
	free(buf);

	return reqs;
}

bool is_erasure_oid(uint64_t oid)
{
	return !is_vdi_obj(oid) && !is_vdi_btree_obj(oid) &&
		!is_ledger_object(oid) &&
		get_vdi_copy_policy(oid_to_vid(oid)) > 0;
}

/* Prepare request iterator and buffer for each replica */
static struct req_iter *prepare_requests(struct request *req, int *nr)
{
	if (is_erasure_oid(req->rq.obj.oid))
		return prepare_erasure_requests(req, nr);
	else
		return prepare_replication_requests(req, nr);
}

static void finish_requests(struct request *req, struct req_iter *reqs,
			    int nr_to_send)
{
	uint64_t oid = req->rq.obj.oid;
	uint32_t len = req->rq.data_length;
	uint64_t off = req->rq.obj.offset;
	int opcode = req->rq.opcode;
	int start = off / SD_EC_DATA_STRIPE_SIZE;
	int end = DIV_ROUND_UP(off + len, SD_EC_DATA_STRIPE_SIZE), i, j;
	int nr_stripe = end - start;

	if (!is_erasure_oid(oid))
		goto out;

	sd_debug("start %d, end %d, send %d, off %"PRIu64 ", len %"PRIu32,
		 start, end, nr_to_send, off, len);

	/* We need to assemble the data strips into the req buffer for read */
	if (opcode == SD_OP_READ_OBJ) {
		char *p, *buf;
		uint8_t policy = req->rq.obj.copy_policy ?:
			get_vdi_copy_policy(oid_to_vid(req->rq.obj.oid));
		int ed = 0, strip_size;

		buf = malloc(SD_EC_DATA_STRIPE_SIZE * nr_stripe);
		if(unlikely(!buf)) {
			goto out;
		}

		ec_policy_to_dp(policy, &ed, NULL);
		strip_size = SD_EC_DATA_STRIPE_SIZE / ed;

		p = buf;
		for (i = 0; i < nr_stripe; i++) {
			for (j = 0; j < nr_to_send; j++) {
				memcpy(p, reqs[j].buf + strip_size * i,
				       strip_size);
				p += strip_size;
			}
		}
		memcpy(req->data, buf + off % SD_EC_DATA_STRIPE_SIZE, len);
		req->rp.data_length = req->rq.data_length;
		free(buf);
	}
	for (i = 0; i < nr_to_send; i++)
		free(reqs[i].buf);
out:
	free(reqs);
}

/*
 * Try our best to read one copy and read local first.
 *
 * Return success if any read succeed. We don't call gateway_forward_request()
 * because we only read once.
 *
 * But don't try the other replicas if the object doesn't exist: then the
 * others don't have it either. Reading an object being recovered waits for
 * that, on the local node as well as on remote ones (see
 * queue_gateway_request() and queue_peer_request()), a node with another
 * epoch fails it with SD_RES_OLD_NODE_VER or SD_RES_NEW_NODE_VER, and a
 * create which fails on some replicas fails the write. So a replica lacking
 * an object that exists would be a bug, and reads of objects which don't
 * exist are common: nvmet reads its own object for every read, whatever
 * the inode says (see uring_read_own_done()).
 */
static int gateway_replication_read(struct request *req)
{
	int i, ret = SD_RES_SUCCESS;
	struct sd_req fwd_hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&fwd_hdr;
	const struct sd_vnode *v;
	const struct sd_vnode *obj_vnodes[SD_MAX_COPIES];
	uint64_t oid = req->rq.obj.oid;
	int nr_copies, j;

	nr_copies = get_req_copy_number(req);

	oid_to_vnodes(oid, &req->vinfo->vroot, nr_copies, obj_vnodes);
	for (i = 0; i < nr_copies; i++) {
		v = obj_vnodes[i];
		if (!vnode_is_local(v))
			continue;
		ret = peer_read_obj(req);
		if (ret == SD_RES_SUCCESS || ret == SD_RES_NO_OBJ)
			goto out;

		sd_err("local read %016"PRIx64" failed, %s", oid,
		       sd_strerror(ret));
		break;
	}

	/*
	 * Read random copy from cluster for better load balance, useful for
	 * reading base VM's COW objects
	 */
	j = random();
	for (i = 0; i < nr_copies; i++) {
		int idx = (i + j) % nr_copies;

		v = obj_vnodes[idx];
		if (vnode_is_local(v))
			continue;
		/*
		 * We need to re-init it because rsp and req share the same
		 * structure.
		 */
		gateway_init_fwd_hdr(&fwd_hdr, &req->rq);
		ret = sheep_exec_req(&v->node->nid, &fwd_hdr, req->data);
		if (ret == SD_RES_NO_OBJ)
			break;
		if (ret != SD_RES_SUCCESS)
			continue;

		/* Read success */
		memcpy(&req->rp, rsp, sizeof(*rsp));
		break;
	}
out:
	return ret;
}

struct forward_info_entry {
	struct pollfd pfd;
	const struct node_id *nid;
	struct sockfd *sfd;
	void *buf;
};

struct forward_info {
	struct forward_info_entry ent[SD_MAX_NODES];
	int nr_sent;
};

static inline void forward_info_update(struct forward_info *fi, int pos)
{
	sd_debug("%d, %d", fi->nr_sent, pos);
	fi->nr_sent--;
	memmove(fi->ent + pos, fi->ent + pos + 1,
		sizeof(struct forward_info_entry) * (fi->nr_sent - pos));
}

static inline void finish_one_entry(struct forward_info *fi, int i)
{
	sockfd_cache_put(fi->ent[i].nid, fi->ent[i].sfd);
	forward_info_update(fi, i);
}

static inline void finish_one_entry_err(struct forward_info *fi, int i)
{
	sockfd_cache_del(fi->ent[i].nid, fi->ent[i].sfd);
	forward_info_update(fi, i);
}

static inline struct forward_info_entry *
forward_info_find(struct forward_info *fi, int fd)
{
	for (int i = 0; i < fi->nr_sent; i++)
		if (fi->ent[i].pfd.fd == fd)
			return &fi->ent[i];

	panic("can't find entry for %d", fd);
	return NULL;
}

struct pfd_info {
	struct pollfd pfds[SD_MAX_NODES];
	int nr;
};

static inline void pfd_info_init(struct forward_info *fi, struct pfd_info *pi)
{
	int i;
	for (i = 0; i < fi->nr_sent; i++)
		pi->pfds[i] = fi->ent[i].pfd;
	pi->nr = fi->nr_sent;
}

/*
 * Wait for all forward requests completion.
 *
 * Even if something goes wrong, we have to wait forward requests completion to
 * avoid interleaved requests.
 *
 * Return error code if any one request fails.
 */
static int wait_forward_request(struct forward_info *fi, struct request *req)
{
	int nr_sent, err_ret = SD_RES_SUCCESS, ret, pollret, i,
	    repeat = MAX_RETRY_COUNT;
	struct pfd_info pi;
	struct sd_rsp *rsp = &req->rp;
	uint32_t err_epoch = 0;
again:
	pfd_info_init(fi, &pi);
	/* decrypted TLS data doesn't make the fd readable */
	pollret = 0;
	for (i = 0; i < pi.nr; i++)
		if (net_tls_pending(pi.pfds[i].fd)) {
			pi.pfds[i].revents = POLLIN;
			pollret++;
		} else
			pi.pfds[i].revents = 0;
	if (!pollret)
		pollret = poll(pi.pfds, pi.nr, 1000 * POLL_TIMEOUT);
	if (pollret < 0) {
		if (errno == EINTR)
			goto again;

		panic("%m");
	} else if (pollret == 0) {
		/*
		 * If IO NIC is down, epoch isn't incremented, so we can't retry
		 * for ever.
		 */
		if (sheep_need_retry(req->rq.epoch) && repeat) {
			repeat--;
			sd_warn("poll timeout %d, disks of some nodes or "
				"network is busy. Going to poll-wait again",
				fi->nr_sent);
			goto again;
		}

		nr_sent = fi->nr_sent;
		/* XXX Blindly close all the connections */
		for (i = 0; i < nr_sent; i++)
			sockfd_cache_del(fi->ent[i].nid, fi->ent[i].sfd);

		return SD_RES_NETWORK_ERROR;
	}

	nr_sent = fi->nr_sent;
	for (i = 0; i < nr_sent; i++)
		if (pi.pfds[i].revents & POLLIN)
			break;
	if (i < nr_sent) {
		int re = pi.pfds[i].revents;
		sd_debug("%d, revents %x", i, re);
		if (re & (POLLERR | POLLHUP | POLLNVAL)) {
			err_ret = SD_RES_NETWORK_ERROR;
			finish_one_entry_err(fi, i);
			goto out;
		}
		if (do_read(pi.pfds[i].fd, rsp, sizeof(*rsp), sheep_need_retry,
			    req->rq.epoch, MAX_RETRY_COUNT)) {
			sd_err("remote node might have gone away");
			err_ret = SD_RES_NETWORK_ERROR;
			finish_one_entry_err(fi, i);
			goto out;
		}

		if (rsp->data_length) {
			struct forward_info_entry *ent;

			ent = forward_info_find(fi, pi.pfds[i].fd);
			if (do_read(pi.pfds[i].fd, ent->buf, rsp->data_length,
				    sheep_need_retry, req->rq.epoch,
				    MAX_RETRY_COUNT)) {
				sd_err("remote node might have gone away");
				err_ret = SD_RES_NETWORK_ERROR;
				finish_one_entry_err(fi, i);
				goto out;
			}
		}
		ret = rsp->result;
		if (ret != SD_RES_SUCCESS) {
			/* a node being reset aborts every request */
			if (ret == SD_RES_RESET)
				sd_debug("fail %016"PRIx64", %s",
					 req->rq.obj.oid, sd_strerror(ret));
			else
				sd_err("fail %016"PRIx64", %s",
				       req->rq.obj.oid, sd_strerror(ret));
			err_ret = ret;
			err_epoch = rsp->epoch;
		}
		finish_one_entry(fi, i);
	}
out:
	if (fi->nr_sent > 0)
		goto again;

	/*
	 * Every reply lands in the same req->rp, so a peer answering after the
	 * one that failed overwrites the epoch belonging to err_ret.  The
	 * gateway needs that epoch to tell 'sleep until our epoch catches up'
	 * from 'retry now'; without it a stale gateway spins on the request at
	 * full speed and starves the main thread.  Put it back.
	 */
	if (err_ret == SD_RES_OLD_NODE_VER)
		rsp->epoch = err_epoch;

	return err_ret;
}

static inline void forward_info_init(struct forward_info *fi, size_t nr_to_send)
{
	int i;
	for (i = 0; i < nr_to_send; i++)
		fi->ent[i].pfd.fd = -1;
	fi->nr_sent = 0;
}

static inline void
forward_info_advance(struct forward_info *fi, const struct node_id *nid,
		     struct sockfd *sfd, void *buf)
{
	fi->ent[fi->nr_sent].nid = nid;
	fi->ent[fi->nr_sent].pfd.fd = sfd->fd;
	fi->ent[fi->nr_sent].pfd.events = POLLIN;
	fi->ent[fi->nr_sent].sfd = sfd;
	fi->ent[fi->nr_sent].buf = buf;
	fi->nr_sent++;
}

/* Runs the local replica's write in-process, without a loopback round
 * trip through the network stack. */
static int forward_write_local(struct request *req)
{
	switch (req->rq.opcode) {
	case SD_OP_WRITE_OBJ:
		return peer_write_obj(req);
	case SD_OP_CREATE_AND_WRITE_OBJ:
		return peer_create_and_write_obj(req);
	default:
		panic("unexpected opcode %d", req->rq.opcode);
	}
}

/*
 * Whether gateway_forward_request() may write the local replica of 'req'
 * directly on this worker thread, rather than forwarding it to ourselves
 * over a loopback socket -- which costs a full round trip through this
 * node's own main thread and peer work queue for every replicated write.
 *
 * Only for plain replicated writes, where every target gets the same data.
 * And only while the request's epoch is still current: the peer path
 * checks the epoch on reception (check_request_epoch()), and on a
 * mismatch we simply keep forwarding so that check still happens. The
 * other peer-side check, waiting for an object under recovery, has
 * already been done for local replicas by queue_gateway_request().
 */
static bool can_write_local(struct request *req)
{
	switch (req->rq.opcode) {
	case SD_OP_WRITE_OBJ:
	case SD_OP_CREATE_AND_WRITE_OBJ:
		break;
	default:
		return false;
	}
	if (is_erasure_oid(req->rq.obj.oid))
		return false;
	return req->rq.epoch == uatomic_read(&sys->cinfo.epoch);
}

/*
 * Write the local replica as the forwarded request to target 'idx' would
 * have done on reception, with the same ec_index: the object cache is
 * keyed by ec_index even for replicated objects.
 */
static int write_local_replica(struct request *req, int idx)
{
	uint8_t ec_index = req->rq.obj.ec_index;
	int ret;

	req->rq.obj.ec_index = idx;
	ret = forward_write_local(req);
	req->rq.obj.ec_index = ec_index;
	return ret;
}

static int gateway_forward_request(struct request *req)
{
	int i, err_ret = SD_RES_SUCCESS;
	uint64_t oid = req->rq.obj.oid;
	struct sd_req hdr;
	const struct sd_node *target_nodes[SD_MAX_NODES];
	int nr_copies = get_req_copy_number(req), nr_reqs, nr_to_send = 0;
	struct req_iter *reqs = NULL;
	unsigned wlen;
	int ret, local_target = -1;
	bool write_local;
	struct forward_info fi;
#ifdef HAVE_RDMA
	struct rdma_forward_info rdma_fi;

	memset(&rdma_fi, 0, sizeof(rdma_fi));
#endif

	sd_debug("%016"PRIx64, oid);

	gateway_init_fwd_hdr(&hdr, &req->rq);
	oid_to_nodes(oid, &req->vinfo->vroot, nr_copies, target_nodes);
	forward_info_init(&fi, nr_copies);
	reqs = prepare_requests(req, &nr_to_send);
	if (!reqs)
		return SD_RES_NETWORK_ERROR;

	/*
	 * For replication, we send number of available zones copies.
	 *
	 * For erasure, we need at least number of data strips to send to avoid
	 * overflow of target_nodes.
	 */
	nr_reqs = nr_to_send;
	if (nr_to_send > nr_copies) {
		uint8_t policy = req->rq.obj.copy_policy ?:
			get_vdi_copy_policy(oid_to_vid(req->rq.obj.oid));
		int ds;
		/* Only for erasure code, nr_to_send might > nr_copies */
		ec_policy_to_dp(policy, &ds, NULL);
		if (nr_copies < ds) {
			sd_err("There isn't enough copies(%d) to send out (%d)",
			       nr_copies, nr_to_send);
			err_ret = SD_RES_SYSTEM_ERROR;
			goto out;
		}
		nr_to_send = ds;
	}

	write_local = can_write_local(req);
	for (i = 0; i < nr_to_send; i++) {
		const struct node_id *nid = &target_nodes[i]->nid;
		struct sockfd *sfd;

		/* Written below, while the remote replicas are in flight */
		if (write_local && local_target < 0 &&
		    node_is_local(target_nodes[i])) {
			local_target = i;
			continue;
		}

		hdr.data_length = reqs[i].dlen;
		wlen = reqs[i].wlen;
		hdr.obj.offset = reqs[i].off;
		hdr.obj.ec_index = i;
		hdr.obj.copy_policy = req->rq.obj.copy_policy;

#ifdef HAVE_RDMA
		if (transport_type_is_rdma(nid->type)) {
			struct rdma_forward_info_entry *e =
				&rdma_fi.ent[rdma_fi.nr_send];

			e->nid = nid;
			ret = rdma_gw_send_req(e, &hdr, reqs[i].buf);
			if (ret != SD_RES_SUCCESS) {
				err_ret = ret;
				break;
			}
			rdma_fi.nr_send++;
			continue;
		}
#endif

		sfd = sockfd_cache_get(nid);
		if (!sfd) {
			err_ret = SD_RES_NETWORK_ERROR;
			break;
		}

		ret = send_req(sfd->fd, &hdr, reqs[i].buf, wlen,
			       sheep_need_retry, req->rq.epoch,
			       MAX_RETRY_COUNT);
		if (ret) {
			sockfd_cache_del(nid, sfd);
			err_ret = SD_RES_NETWORK_ERROR;
			sd_debug("fail %d", ret);
			break;
		}
		forward_info_advance(&fi, nid, sfd, reqs[i].buf);
	}

	/*
	 * If sending failed the whole request is retried anyway, so there is
	 * no point in writing the local replica now.
	 */
	if (local_target >= 0 && err_ret == SD_RES_SUCCESS) {
		ret = write_local_replica(req, local_target);
		if (ret != SD_RES_SUCCESS) {
			sd_debug("local write failed: %s", sd_strerror(ret));
			err_ret = ret;
		}
	}

	sd_debug("nr_sent %d, err %x", fi.nr_sent, err_ret);
	if (fi.nr_sent > 0) {
		ret = wait_forward_request(&fi, req);
		if (ret != SD_RES_SUCCESS)
			err_ret = ret;
	}
#ifdef HAVE_RDMA
	if (rdma_fi.nr_send > 0) {
		ret = rdma_gw_wait(&rdma_fi);
		if (ret != SD_RES_SUCCESS)
			err_ret = ret;
	}
#endif

out:
	finish_requests(req, reqs, nr_reqs);
	return err_ret;
}

static int prepare_obj_refcnt(const struct sd_req *hdr, uint32_t *vids,
			      struct generation_reference *refs)
{
	int ret;
	size_t nr_vids = hdr->data_length / sizeof(*vids);
	uint64_t offset;
	int start;

	offset = hdr->obj.offset - offsetof(struct sd_inode, data_vdi_id);
	start = offset / sizeof(*vids);

	ret = sd_read_object_fwd(hdr->obj.oid, (char *)vids,
				 nr_vids * sizeof(vids[0]),
				 offsetof(struct sd_inode, data_vdi_id[start]));
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to read vdi, %016" PRIx64, hdr->obj.oid);
		return ret;
	}

	ret = sd_read_object_fwd(hdr->obj.oid, (char *)refs,
				 nr_vids * sizeof(refs[0]),
				 offsetof(struct sd_inode, gref[start]));
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to read vdi, %016" PRIx64, hdr->obj.oid);
		return ret;
	}

	return ret;
}

/*
 * This function decreases a refcnt of vid_to_data_oid(old_vid, idx) and
 * increases one of vid_to_data_oid(new_vid, idx)
 */
static void update_obj_refcnt(uint64_t offset, int start,
			     size_t nr_vids, uint32_t *vids, uint32_t *new_vids,
			     struct generation_reference *refs)
{
	int i, ret = SD_RES_SUCCESS;

	for (i = 0; i < nr_vids; i++) {
		if (vids[i] == 0 || vids[i] == new_vids[i])
			continue;

		ret = sd_dec_object_refcnt(vid_to_data_oid(vids[i], i + start),
					   refs[i].generation, refs[i].count);
		if (ret != SD_RES_SUCCESS)
			sd_err("fail, %d", ret);
	}
}

static bool is_inode_refresh_req(struct request *req)
{
	uint64_t oid = req->rq.obj.oid;
	uint32_t data_length = req->rq.data_length;
	uint32_t offset = req->rq.obj.offset;

	if (!is_vdi_obj(oid))
		return false;

	if (offset)
		return false;

	if (data_length != data_vid_offset(SD_INODE_DATA_INDEX))
		return false;

	return true;
}

int gateway_read_obj(struct request *req)
{
	uint64_t oid = req->rq.obj.oid;
	int ret;

	if ((req->rq.flags & SD_FLAG_CMD_TGT) &&
	    !is_inode_refresh_req(req) &&
	    is_refresh_required(oid_to_vid(oid))) {
		sd_debug("refresh is required: %016"PRIx64, oid);
		return SD_RES_INODE_INVALIDATED;
	}

	if (is_erasure_oid(oid))
		ret = gateway_forward_request(req);
	else
		ret = gateway_replication_read(req);

	if (ret != SD_RES_SUCCESS)
		return ret;

	if (is_inode_refresh_req(req))
		validate_myself(oid_to_vid(oid));

	return ret;
}

struct update_obj_refcnt_work {
	struct work work;

	uint64_t offset;
	int start;

	size_t nr_vids;
	uint32_t *vids, *new_vids;

	struct generation_reference *refs;
};

static void async_update_obj_refcnt_work(struct work *work)
{
	struct update_obj_refcnt_work *w =
		container_of(work, struct update_obj_refcnt_work, work);

	sd_debug("async update of object reference count start: %p", w);
	update_obj_refcnt(w->offset, w->start, w->nr_vids, w->vids,
			  w->new_vids, w->refs);
}

static void async_update_obj_refcnt_done(struct work *work)
{
	struct update_obj_refcnt_work *w =
		container_of(work, struct update_obj_refcnt_work, work);

	sd_debug("async update of object reference count done: %p", w);

	free(w->vids);
	free(w->new_vids);
	free(w->refs);

	free(w);
}

/*
 * A write to data_vdi_id[] drops the references to the data objects it
 * overwrites, and reclaims those no longer referenced -- unless the
 * entries are no VIDs of data objects at all, see SD_FLAG_CMD_NO_REFCNT:
 * slot N of an ACL would reclaim object N of the VDI it held.
 */
static bool counts_data_refs(const struct sd_req *hdr)
{
	return is_data_vid_update(hdr) &&
		!(hdr->flags & SD_FLAG_CMD_NO_REFCNT);
}

int gateway_write_obj(struct request *req)
{
	uint64_t oid = req->rq.obj.oid;
	int ret;
	struct sd_req *hdr = &req->rq;
	uint32_t *vids = NULL, *new_vids = req->data;
	struct generation_reference *refs = NULL, *zeroed_refs = NULL;
	struct update_obj_refcnt_work *refcnt_work;
	size_t nr_vids = hdr->data_length / sizeof(*vids);

	if ((req->rq.flags & SD_FLAG_CMD_TGT) &&
	    is_refresh_required(oid_to_vid(oid))) {
		sd_debug("refresh is required: %016"PRIx64, oid);
		return SD_RES_INODE_INVALIDATED;
	}

	if (oid_is_readonly(oid))
		return SD_RES_READONLY;
	/*
	 * Nor may the NVMe target (SD_FLAG_CMD_TGT, or SD_FLAG_CMD_SYNC_RECLAIM
	 * for a discard) update data_vdi_id[] of a snapshot: it may still
	 * serve a VDI which has just become one, until it switches to the
	 * new working VDI (see replace_namespace_vdi()), and a discard would
	 * drop objects of the snapshot.
	 */
	if ((hdr->flags & (SD_FLAG_CMD_TGT | SD_FLAG_CMD_SYNC_RECLAIM)) &&
	    is_data_vid_update(hdr) && vid_is_snapshot(oid_to_vid(oid)))
		return SD_RES_READONLY;

	if (counts_data_refs(hdr)) {
		invalidate_other_nodes(oid_to_vid(oid));

		/* read the previous vids to discard their references later */
		vids = calloc(nr_vids, sizeof(*vids));
		if (!vids)
			return SD_RES_NO_MEM;

		refs = calloc(nr_vids, sizeof(*refs));
		if (!refs) {
			free(vids);
			return SD_RES_NO_MEM;
		}

		zeroed_refs = calloc(nr_vids, sizeof(*zeroed_refs));
		if (!zeroed_refs) {
			free(vids);
			free(refs);
			return SD_RES_NO_MEM;
		}

		ret = prepare_obj_refcnt(hdr, vids, refs);
		if (ret != SD_RES_SUCCESS)
			goto out;
	}

	ret = gateway_forward_request(req);
	if (ret != SD_RES_SUCCESS)
		goto out;

	if (counts_data_refs(hdr)) {
		uint64_t offset;
		int start;

		offset = hdr->obj.offset
			- offsetof(struct sd_inode, data_vdi_id);
		start = offset / sizeof(*vids);

		sd_debug("update reference counts, %016" PRIx64, hdr->obj.oid);

		ret = sd_write_object_fwd(hdr->obj.oid, (char *)zeroed_refs,
				      nr_vids * sizeof(*zeroed_refs),
				      offsetof(struct sd_inode, gref)
				      + start * sizeof(*zeroed_refs), false, 0);
		if (ret != SD_RES_SUCCESS) {
			sd_err("updating reference count of inode object %016"
			       PRIx64 " failed: %s", hdr->obj.oid,
			       sd_strerror(ret));

			goto out;
		}

		if (!(sys->cinfo.flags & SD_CLUSTER_FLAG_RECYCLE_VID) &&
		    !(hdr->flags & SD_FLAG_CMD_SYNC_RECLAIM)) {
			sd_debug("update ledger objects of %016"PRIx64,
				 hdr->obj.oid);
			refcnt_work = zalloc(sizeof(*refcnt_work));
			if (!refcnt_work) {
				ret = SD_RES_NO_MEM;
				goto out;
			}

			refcnt_work->new_vids = calloc(hdr->data_length,
						       sizeof(uint32_t));
			if (!refcnt_work->new_vids) {
				free(refcnt_work);
				ret = SD_RES_NO_MEM;
				goto out;
			}
			memcpy(refcnt_work->new_vids, new_vids,
			       hdr->data_length);

			refcnt_work->vids = vids;
			refcnt_work->refs = refs;
			refcnt_work->nr_vids = nr_vids;
			refcnt_work->offset = offset;
			refcnt_work->start = start;

			refcnt_work->work.fn = async_update_obj_refcnt_work;
			refcnt_work->work.done = async_update_obj_refcnt_done;

			queue_work(sys->reclaim_wqueue, &refcnt_work->work);
			/* owned by refcnt_work now */
			vids = NULL;
			refs = NULL;
		} else {
			/*
			 * async ledger update can cause invalid reference
			 * counting and data loss:
			 * https://github.com/sheepdog/sheepdog/issues/315
			 *
			 * It also may remove a data object only after the
			 * caller has seen the write complete: so a caller
			 * dropping its own objects and then reusing their
			 * indices (as for a discard) would get its new
			 * objects removed from under it. Such callers ask
			 * for SD_FLAG_CMD_SYNC_RECLAIM.
			 */
			update_obj_refcnt(offset, start, nr_vids,
					  vids, new_vids, refs);
		}
	}

out:
	free(vids);
	free(refs);
	free(zeroed_refs);

	return ret;
}

static int gateway_handle_cow(struct request *req)
{
	uint64_t oid = req->rq.obj.oid;
	size_t len = get_objsize(oid, get_vdi_object_size(oid_to_vid(oid)));
	struct sd_req *req_hdr = &req->rq, orig_hdr = req->rq;
	void *orig_data = req->data;
	char *buf = NULL;
	int ret;

	if ((uint64_t)req_hdr->obj.offset + req_hdr->data_length > len)
		return SD_RES_INVALID_PARMS;

	ret = posix_memalign((void **)&buf, getpagesize(), len);
	if(unlikely(ret)) {
		ret = SD_RES_NO_MEM;
		goto out;
	}
	memset(buf, 0, len);

	if (req->rq.data_length != len) {
		/* Partial write, need read the copy first */
		ret = sd_read_object_fwd(req_hdr->obj.cow_oid, buf, len, 0);
		if (ret != SD_RES_SUCCESS)
			goto out;
	}

	memcpy(buf + req_hdr->obj.offset, req->data, req_hdr->data_length);

	if (is_erasure_oid(oid)) {
		/* true to CREATE */
		ret = sd_write_object_fwd(oid, buf, len, 0, true,
					  req_hdr->flags & SD_FLAG_CMD_FUA);
		goto out;
	}

	/*
	 * Have the replicas create the object from the whole of buf, but
	 * write just the range written into it should it exist already,
	 * created through another node meanwhile, or with an outdated
	 * inode which still refers to the parent: buf would overwrite the
	 * data written there with the parent's (see
	 * default_create_and_write()). The strips of an erasure coded
	 * object don't map to that range, though.
	 */
	req_hdr->obj.cow_offset = orig_hdr.obj.offset;
	req_hdr->obj.cow_length = orig_hdr.data_length;
	req_hdr->obj.offset = 0;
	req_hdr->data_length = len;
	req->data = buf;
	ret = gateway_forward_request(req);
	/* Restore the request, which gets retried as is on failure */
	*req_hdr = orig_hdr;
	req->data = orig_data;
out:
	free(buf);
	return ret;
}

int gateway_create_and_write_obj(struct request *req)
{
	uint64_t oid = req->rq.obj.oid;

	if ((req->rq.flags & SD_FLAG_CMD_TGT) &&
	    is_refresh_required(oid_to_vid(oid))) {
		sd_debug("refresh is required: %016"PRIx64, oid);
		return SD_RES_INODE_INVALIDATED;
	}

	if (oid_is_readonly(oid))
		return SD_RES_READONLY;

	if (req->rq.flags & SD_FLAG_CMD_COW)
		return gateway_handle_cow(req);

	return gateway_forward_request(req);
}

int gateway_remove_obj(struct request *req)
{
	return gateway_forward_request(req);
}

int gateway_decref_object(struct request *req)
{
	return gateway_forward_request(req);
}
