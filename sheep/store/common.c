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

#include <libgen.h>
#include <linux/falloc.h>

#include "sheep_priv.h"
#include "json.h"

char *obj_path;
char *epoch_path;

struct store_driver *sd_store;
LIST_HEAD(store_drivers);

#define sector_algined(x) ({ ((x) & (SECTOR_SIZE - 1)) == 0; })

static inline bool iocb_is_aligned(const struct siocb *iocb)
{
	return  sector_algined(iocb->offset) && sector_algined(iocb->length);
}

int prepare_iocb(uint64_t oid, const struct siocb *iocb, bool create)
{
	int syncflag = create ? O_SYNC : O_DSYNC;
	int flags = syncflag | O_RDWR;

	if (uatomic_is_true(&sys->use_journal) ||
	    (sys->nosync && !iocb->fua))
		flags &= ~syncflag;

	if (sys->backend_dio && is_data_obj(oid) && iocb_is_aligned(iocb)) {
		if (!is_aligned_to_pagesize(iocb->buf))
			panic("Memory isn't aligned to pagesize %p, oid: %016"PRIx64, iocb->buf, oid);
		flags |= O_DIRECT;
	}

	/*
	 * The file a creating caller opens is its own temporary one (see
	 * get_store_tmp_path()), so there is nobody else's data to clobber
	 * here.  Truncate rather than insist on O_EXCL: a leftover from a
	 * previous incarnation of this thread must not stop us from writing.
	 */
	if (create)
		flags |= O_CREAT | O_TRUNC;

	return flags;
}

int err_to_sderr(const char *path, uint64_t oid, int err)
{
	struct stat s;
	char p[PATH_MAX], *dir;

	/* Use a temporary buffer since dirname() may modify its argument. */
	pstrcpy(p, sizeof(p), path);
	dir = dirname(p);

	sd_debug("%s", path);
	switch (err) {
	case ENOENT:
		if (stat(dir, &s) < 0) {
			sd_err("%s corrupted", dir);
			return md_handle_eio(dir);
		}
		sd_debug("object %016" PRIx64 " not found locally", oid);
		return SD_RES_NO_OBJ;
	case ENOSPC:
		/* TODO: stop automatic recovery */
		sd_err("diskfull, oid=%016"PRIx64, oid);
		return SD_RES_NO_SPACE;
	case EMFILE:
	case ENFILE:
	case EINTR:
	case EAGAIN:
	case EEXIST:
		sd_err("%m, oid=%016"PRIx64, oid);
		/* make gateway try again */
		return SD_RES_NETWORK_ERROR;
	default:
		sd_err("oid=%016"PRIx64", %m", oid);
		return md_handle_eio(dir);
	}
}

int discard(int fd, uint64_t start, uint32_t end)
{
	int ret = xfallocate(fd, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE,
			     start, end - start);
	if (ret < 0) {
		if (errno == ENOSYS || errno == EOPNOTSUPP)
			sd_info("FALLOC_FL_PUNCH_HOLE is not supported "
				"on this filesystem");
		else
			sd_err("failed to discard object, %m");
	}

	return ret;
}

bool store_id_match(enum store_id id)
{
	return (sd_store->id == id);
}

static int store_sync_one(const char *path)
{
	int fd, ret = SD_RES_SUCCESS;

	fd = open(path, O_RDONLY | O_DIRECTORY);
	if (fd < 0) {
		sd_err("failed to open %s for syncfs, %m", path);
		return SD_RES_EIO;
	}
	if (syncfs(fd) < 0) {
		sd_err("failed to syncfs %s, %m", path);
		ret = SD_RES_EIO;
	}
	close(fd);
	return ret;
}

/*
 * Flushes every disk sheep stores objects on to stable media. Deliberately
 * narrower than sync(2): this node's object store may share the host with
 * other filesystems that have nothing to do with it -- most notably, in an
 * NVMe-oF loopback setup, the very filesystem a client mounted on top of a
 * VDI this node is exporting. A plain sync() would also wait on flushing
 * that, creating a dependency from this node's own durability work back
 * onto I/O this node itself needs to keep servicing to make progress.
 */
int store_sync(void)
{
	return for_each_obj_path(store_sync_one);
}

/*
 * store_sync() for the object stores of all nodes: the replicas of an
 * object are on other nodes than ours, mostly. The other nodes sync
 * theirs (SD_OP_FLUSH_PEER) while we sync ours.
 *
 * A node failing to sync fails it: it holds replicas which might never
 * make it to disk, and might serve reads from them still. Whereas a
 * node we can't reach gets left out of the cluster, and its objects
 * recovered from the replicas synced here.
 */
worker_fn int cluster_store_sync(void)
{
	struct vnode_info *vinfo = get_vnode_info();
	struct sync_target {
		const struct node_id *nid;
		struct sockfd *sfd;
	} *sent;
	uint32_t epoch = sys_epoch();
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	struct sd_node *n;
	int nr_sent = 0, ret;

	if (!vinfo)
		return store_sync();

	sent = xcalloc(vinfo->nr_nodes, sizeof(*sent));
	rb_for_each_entry(n, &vinfo->nroot, rb) {
		struct sockfd *sfd;

		if (node_is_local(n))
			continue;
#ifdef HAVE_RDMA
		/* Synced one after the other below */
		if (transport_type_is_rdma(n->nid.type))
			continue;
#endif
		sfd = sockfd_cache_get(&n->nid);
		if (!sfd) {
			sd_warn("can't sync %s: not connected",
				node_to_str(n));
			continue;
		}
		sd_init_req(&hdr, SD_OP_FLUSH_PEER);
		hdr.epoch = epoch;
		if (send_req(sfd->fd, &hdr, NULL, 0, sheep_need_retry, epoch,
			     MAX_RETRY_COUNT) < 0) {
			sd_warn("can't sync %s: %m", node_to_str(n));
			sockfd_cache_del(&n->nid, sfd);
			continue;
		}
		sent[nr_sent].nid = &n->nid;
		sent[nr_sent++].sfd = sfd;
	}

	ret = store_sync();

	for (int i = 0; i < nr_sent; i++) {
		const struct node_id *nid = sent[i].nid;
		struct sockfd *sfd = sent[i].sfd;

		if (do_read(sfd->fd, rsp, sizeof(*rsp), sheep_need_retry,
			    epoch, MAX_RETRY_COUNT) < 0) {
			sd_warn("can't sync %s: %m",
				node_id_to_str(nid, false));
			sockfd_cache_del(nid, sfd);
			continue;
		}
		sockfd_cache_put(nid, sfd);
		if (rsp->result != SD_RES_SUCCESS) {
			sd_err("failed to sync %s: %s",
			       node_id_to_str(nid, false),
			       sd_strerror(rsp->result));
			ret = rsp->result;
		}
	}

#ifdef HAVE_RDMA
	rb_for_each_entry(n, &vinfo->nroot, rb) {
		int err;

		if (node_is_local(n) || !transport_type_is_rdma(n->nid.type))
			continue;
		sd_init_req(&hdr, SD_OP_FLUSH_PEER);
		hdr.epoch = epoch;
		err = sheep_exec_req(&n->nid, &hdr, NULL);
		if (err < 0)
			sd_warn("can't sync %s: %s", node_to_str(n),
				strerror(-err));
		else if (err != SD_RES_SUCCESS) {
			sd_err("failed to sync %s: %s", node_to_str(n),
			       sd_strerror(err));
			ret = err;
		}
	}
#endif

	free(sent);
	put_vnode_info(vinfo);
	return ret;
}

int update_epoch_log(uint32_t epoch, struct sd_node *nodes, size_t nr_nodes)
{
	struct json_object *obj;
	int ret, len;
	time_t t;
	struct tm *tm;
	char path[PATH_MAX], timestr[128];
	const char *buf;

	sd_debug("update epoch: %d, %zu", epoch, nr_nodes);

	obj = json_object_new_object();
	time(&t);
	tm = localtime(&t);
	strftime(timestr, sizeof(timestr), TIME_FORMAT, tm);
	json_object_object_add(obj, "timestamp",
			       json_object_new_string(timestr));
	nodes_to_json(nodes, nr_nodes, obj);
	buf = json_object_to_json_string(obj);
	len = strlen(buf);

	snprintf(path, sizeof(path), "%s%08u.json", epoch_path, epoch);

	ret = atomic_create_and_write(path, buf, len, true, false);

	json_object_put(obj);
	return ret;
}

/* Remove the local epoch log 'epoch', in either file format */
int remove_epoch_log(uint32_t epoch)
{
	char path[PATH_MAX];
	int ret = 0;

	sd_debug("remove epoch: %d", epoch);

	snprintf(path, sizeof(path), "%s%08u.json", epoch_path, epoch);
	if (unlink(path) < 0 && errno != ENOENT) {
		sd_err("failed to remove %s, %m", path);
		ret = -1;
	}
	snprintf(path, sizeof(path), "%s%08u", epoch_path, epoch);
	if (unlink(path) < 0 && errno != ENOENT) {
		sd_err("failed to remove %s, %m", path);
		ret = -1;
	}
	return ret;
}

static int do_epoch_log_read_json(int fd, uint32_t epoch, struct sd_node *nodes,
		int len, int *nr_nodes, time_t *timestamp)
{
	struct json_object *obj;
	struct json_object_iterator itb, ite;
	unsigned int max_nodes;

	max_nodes = len / sizeof(struct sd_node);
	obj = json_object_from_fd(fd);
	if (!obj) {
		sd_debug("Cannot parse epoch %"PRIu32" log", epoch);
		goto err;
	}

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);

		if (!strcmp(key, "timestamp")) {
			const char *timestr = json_object_get_string(val_obj);
			struct tm tm;

			strptime(timestr, TIME_FORMAT, &tm);
			if (timestamp)
				*timestamp = mktime(&tm);
		} else if (!strcmp(key, "nodes")) {
			unsigned int num_nodes =
				json_object_array_length(val_obj);
			if (num_nodes > max_nodes) {
				json_object_put(obj);
				sd_warn("Only have space for %u from %u nodes of epoch log",
					max_nodes, num_nodes);
				*nr_nodes = num_nodes;
				return SD_RES_BUFFER_SMALL;
			}
			json_to_nodes(val_obj, nodes, nr_nodes);
		} else
			sd_warn("Unhandled json attribute '%s'", key);
		json_object_iter_next(&itb);
	}
	json_object_put(obj);
	return SD_RES_SUCCESS;
err:
	return SD_RES_NO_TAG;
}

static int do_epoch_log_read(int fd, uint32_t epoch, struct sd_node *nodes,
		int len, int *nr_nodes, time_t *timestamp)
{
	int ret, buf_len;
	struct stat epoch_stat;

	memset(&epoch_stat, 0, sizeof(epoch_stat));
	ret = fstat(fd, &epoch_stat);
	if (ret < 0) {
		sd_err("failed to stat epoch %"PRIu32" log, %m", epoch);
		goto err;
	}

	buf_len = epoch_stat.st_size - sizeof(*timestamp);
	if (buf_len < 0) {
		sd_err("invalid epoch %"PRIu32" log", epoch);
		goto err;
	}
	if (len < buf_len) {
		sd_warn("only have buffer for %u of %u bytes of epoch log",
			len, buf_len);
		close(fd);
		*nr_nodes = buf_len / sizeof(struct sd_node);
		return SD_RES_BUFFER_SMALL;
	}

	ret = xread(fd, nodes, buf_len);
	if (ret < 0) {
		sd_err("failed to read epoch %"PRIu32" log, %m", epoch);
		goto err;
	}

	/* Broken epoch, just ignore */
	if (ret % sizeof(struct sd_node) != 0) {
		sd_err("invalid epoch %"PRIu32" log", epoch);
		goto err;
	}

	*nr_nodes = ret / sizeof(struct sd_node);

	if (timestamp) {
		ret = xread(fd, timestamp, sizeof(*timestamp));
		if (ret != sizeof(*timestamp)) {
			sd_err("invalid epoch %"PRIu32" log", epoch);
			goto err;
		}
	}

	close(fd);
	return SD_RES_SUCCESS;
err:
	return SD_RES_NO_TAG;
}

int epoch_log_read(uint32_t epoch, struct sd_node *nodes,
				int len, int *nr_nodes)
{
	char path[PATH_MAX];
	int fd, ret;

	snprintf(path, sizeof(path), "%s%08u.json", epoch_path, epoch);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		snprintf(path, sizeof(path), "%s%08u", epoch_path, epoch);
		fd = open(path, O_RDONLY);
		if (fd < 0) {
			sd_debug("failed to open epoch %"PRIu32" log, %m",
				 epoch);
			return SD_RES_NO_TAG;
		}
		ret = do_epoch_log_read(fd, epoch, nodes, len,
					nr_nodes, NULL);
	} else
		ret = do_epoch_log_read_json(fd, epoch, nodes, len,
					     nr_nodes, NULL);
	close(fd);
	return ret;
}

int epoch_log_read_with_timestamp(uint32_t epoch, struct sd_node *nodes,
				int len, int *nr_nodes, time_t *timestamp)
{
	char path[PATH_MAX];
	int fd, ret;

	snprintf(path, sizeof(path), "%s%08u.json", epoch_path, epoch);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		snprintf(path, sizeof(path), "%s%08u", epoch_path, epoch);
		fd = open(path, O_RDONLY);
		if (fd < 0) {
			sd_debug("failed to open epoch %"PRIu32" log, %m",
				 epoch);
			return SD_RES_NO_TAG;
		}
		return do_epoch_log_read(fd, epoch, nodes, len,
					 nr_nodes, timestamp);
	} else
		ret = do_epoch_log_read_json(fd, epoch, nodes, len,
					     nr_nodes, timestamp);
	close(fd);
	return ret;
}

uint32_t get_latest_epoch(void)
{
	DIR *dir;
	struct dirent *d;
	uint32_t e, epoch = 0;
	char *p;

	dir = opendir(epoch_path);
	if (!dir)
		panic("failed to get the latest epoch: %m");

	while ((d = readdir(dir))) {
		if (strlen(d->d_name) > 8) {
			if (strcmp(d->d_name + 8, ".json"))
				continue;
		} else if (strlen(d->d_name) != 8)
			continue;
		sd_debug("checking %s", d->d_name);
		errno = 0;
		e = strtol(d->d_name, &p, 10);
		if (d->d_name == p || errno) {
			sd_debug("Invalid epoch file name");
			continue;
		}

		sd_debug("found epoch %u", e);
		if (e > epoch)
			epoch = e;
	}
	closedir(dir);

	return epoch;
}

int lock_base_dir(const char *d)
{
#define LOCK_PATH "/lock"
	char *lock_path;
	int ret = 0;
	int fd, len = strlen(d) + strlen(LOCK_PATH) + 1;

	lock_path = xzalloc(len);
	snprintf(lock_path, len, "%s" LOCK_PATH, d);

	fd = open(lock_path, O_WRONLY|O_CREAT, sd_def_fmode);
	if (fd < 0) {
		sd_err("failed to open lock file %s (%m)", lock_path);
		ret = -1;
		goto out;
	}

	if (lockf(fd, F_TLOCK, 1) < 0) {
		if (errno == EACCES || errno == EAGAIN)
			sd_err("another sheep daemon is using %s", d);
		else
			sd_err("unable to get base dir lock (%m)");
		ret = -1;
		goto out;
	}

out:
	free(lock_path);
	return ret;
}

int init_base_path(const char *d)
{
	if (xmkdir(d, sd_def_dmode) < 0) {
		sd_err("cannot create the directory %s (%m)", d);
		return -1;
	}

	return 0;
}

static inline int check_path_len(const char *path)
{
	int len = strlen(path);
	if (len > PATH_MAX) {
		sd_err("insanely long object directory %s", path);
		return -1;
	}

	return 0;
}

static int is_meta_store(const char *path)
{
	char conf[PATH_MAX];
	char epoch[PATH_MAX];

	snprintf(conf, PATH_MAX, "%s/config", path);
	snprintf(epoch, PATH_MAX, "%s/epoch", path);
	if (!access(conf, R_OK) && !access(epoch, R_OK))
		return true;

	return false;
}

static int init_obj_path(const char *base_path, char *argp)
{
	char *p = NULL;
	int len;

	if (check_path_len(base_path) < 0)
		return -1;

#define OBJ_PATH "/obj"
	len = strlen(base_path) + strlen(OBJ_PATH) + 1;
	obj_path = xzalloc(len);
	snprintf(obj_path, len, "%s" OBJ_PATH, base_path);

	/* Eat up the first component */
	if (argp) {
		strtok(argp, ",");
		p = strtok(NULL, ",");
	}
	if (!p) {
		/*
		 * If We have only one path, meta-store and object-store share
		 * it. This is helpful to upgrade old sheep cluster to
		 * the MD-enabled.
		 */
		md_add_disk(obj_path, false);
	} else {
		do {
			if (is_meta_store(p)) {
				sd_err("%s is meta-store, abort", p);
				return -1;
			}
			md_add_disk(p, false);
		} while ((p = strtok(NULL, ",")));
	}

	if (md_nr_disks() <= 0) {
		sd_err("There isn't any available disk!");
		return -1;
	}

	return xmkdir(obj_path, sd_def_dmode);
}

static int init_epoch_path(const char *base_path)
{
#define EPOCH_PATH "/epoch/"
	int len = strlen(base_path) + strlen(EPOCH_PATH) + 1;
	epoch_path = xzalloc(len);
	snprintf(epoch_path, len, "%s" EPOCH_PATH, base_path);

	return xmkdir(epoch_path, sd_def_dmode);
}

/*
 * If the node is gateway, this function only finds the store driver.
 * Otherwise, this function initializes the backend store
 */
int init_store_driver(bool is_gateway)
{
	char driver_name[STORE_LEN], *p;

	if (strlen((const char *)sys->ninfo.store))
		pstrcpy(driver_name, sizeof(driver_name),
			(char *)sys->ninfo.store);
	else
		pstrcpy(driver_name, sizeof(driver_name),
			(char *)sys->cinfo.default_store);

	p = memchr(driver_name, '\0', STORE_LEN);
	if (!p) {
		/*
		 * If the driver name is not NUL terminated we are in deep
		 * trouble, let's get out here.
		 */
		sd_debug("store name not NUL terminated");
		return SD_RES_NO_STORE;
	}

	/*
	 * The store file might not exist in case this is a new sheep that
	 * never joined a cluster before.
	 */
	if (p == driver_name)
		return 0;

	sd_store = find_store_driver(driver_name);
	if (!sd_store) {
		sd_debug("store %s not found", driver_name);
		return SD_RES_NO_STORE;
	}

	if (is_gateway)
		return SD_RES_SUCCESS;

	return sd_store->init();
}

int init_disk_space(const char *base_path)
{
	int ret = SD_RES_SUCCESS;
	uint64_t space_size = 0, mds;
	struct statvfs fs;

	if (sys->gateway_only)
		goto out;

	/* We need to init md even we don't need to update space */
	mds = md_init_space();

	/* If it is restarted */
	ret = get_node_space(&space_size);
	if (space_size != 0) {
		sys->disk_space = space_size;
		goto out;
	}

	/* User has specified the space at startup */
	if (sys->disk_space) {
		ret = set_node_space(sys->disk_space);
		goto out;
	}

	if (mds) {
		sys->disk_space = mds;
	} else {
		ret = statvfs(base_path, &fs);
		if (ret < 0) {
			sd_debug("get disk space failed %m");
			ret = SD_RES_EIO;
			goto out;
		}
		sys->disk_space = (uint64_t)fs.f_frsize * fs.f_bavail;
	}

	ret = set_node_space(sys->disk_space);
out:
	sd_debug("disk free space is %" PRIu64, sys->disk_space);
	return ret;
}

/* Initialize all the global pathnames used internally */
int init_global_pathnames(const char *d, char *argp)
{
	int ret;

	ret = init_obj_path(d, argp);
	if (ret)
		return ret;

	ret = init_epoch_path(d);
	if (ret)
		return ret;

	init_config_path(d);

	return 0;
}

static int __sd_write_object(uint64_t oid, uint64_t cow_oid,
			     char *data, unsigned int datalen,
			     uint64_t offset, bool create, uint16_t flags)
{
	struct sd_req hdr;
	int ret;

	if (create)
		sd_init_req(&hdr, SD_OP_CREATE_AND_WRITE_OBJ);
	else
		sd_init_req(&hdr, SD_OP_WRITE_OBJ);
	hdr.flags = SD_FLAG_CMD_WRITE | flags;
	/* See sd_write_object_async() */
	if (create && cow_oid)
		hdr.flags |= SD_FLAG_CMD_COW;
	hdr.data_length = datalen;

	hdr.obj.oid = oid;
	hdr.obj.cow_oid = cow_oid;
	hdr.obj.offset = offset;

	ret = exec_local_req(&hdr, data);
	/*
	 * An invalidated inode is the coherence protocol at work, not a
	 * failure: SD_FLAG_CMD_TGT callers refresh and retry.  Likewise
	 * for nvmet writes a read-only object, as the VDI has just become
	 * a snapshot and the namespace is about to switch to the new
	 * working VDI (see ns_readonly_status()), and a node being reset,
	 * which the host retries.
	 */
	if ((ret == SD_RES_READONLY || ret == SD_RES_RESET) &&
	    (flags & (SD_FLAG_CMD_TGT | SD_FLAG_CMD_SYNC_RECLAIM)))
		sd_debug("failed to write object %016" PRIx64 ", %s", oid,
			 sd_strerror(ret));
	else if (ret != SD_RES_SUCCESS && ret != SD_RES_INODE_INVALIDATED)
		sd_err("failed to write object %016" PRIx64 ", %s", oid,
			   sd_strerror(ret));

	return ret;
}

int sd_write_object(uint64_t oid, char *data, unsigned int datalen,
		    uint64_t offset, bool create)
{
	return __sd_write_object(oid, 0, data, datalen, offset, create, 0);
}

/* 'flags' are the request flags besides SD_FLAG_CMD_FWD, e.g. SD_FLAG_CMD_FUA */
int sd_write_object_fwd(uint64_t oid, char *data, unsigned int datalen,
			uint64_t offset, bool create, uint16_t flags)
{
	return __sd_write_object(oid, 0, data, datalen, offset, create,
				 SD_FLAG_CMD_FWD | flags);
}

/*
 * Like sd_write_object(), but for a write to data_vdi_id[] the objects it
 * drops get reclaimed before this returns, not asynchronously some time
 * later (see gateway_write_obj()).
 */
int sd_write_object_sync_reclaim(uint64_t oid, char *data,
				 unsigned int datalen, uint64_t offset)
{
	return __sd_write_object(oid, 0, data, datalen, offset, false,
				 SD_FLAG_CMD_SYNC_RECLAIM);
}

int sd_write_object_tgt(uint64_t oid, uint64_t cow_oid,
			char *data, unsigned int datalen,
			uint64_t offset, bool create)
{
	return __sd_write_object(oid, cow_oid, data, datalen, offset,
				 create, SD_FLAG_CMD_TGT);
}

/*
 * Creating 'oid' with a 'cow_oid' copies the data of 'cow_oid' (the
 * object of the parent of a clone) into what isn't written of 'oid'.
 *
 * 'flags' are the request flags besides SD_FLAG_CMD_WRITE: e.g.
 * SD_FLAG_CMD_TGT to have the request fail with SD_RES_INODE_INVALIDATED
 * if our cached inode needs a refresh first, SD_FLAG_CMD_FUA, or
 * SD_FLAG_CMD_SYNC_RECLAIM (see sd_write_object_sync_reclaim()).
 */
void sd_write_object_async(uint64_t oid, uint64_t cow_oid,
			   char *data, unsigned int datalen,
			   uint64_t offset, bool create, uint16_t flags,
			   local_req_cb_t done, void *arg)
{
	struct sd_req hdr;

	if (create)
		sd_init_req(&hdr, SD_OP_CREATE_AND_WRITE_OBJ);
	else
		sd_init_req(&hdr, SD_OP_WRITE_OBJ);
	hdr.flags = SD_FLAG_CMD_WRITE | flags;
	/*
	 * Without SD_FLAG_CMD_COW, gateway_create_and_write_obj() ignores
	 * cow_oid, and the rest of the object reads as zeroes.
	 */
	if (create && cow_oid)
		hdr.flags |= SD_FLAG_CMD_COW;
	hdr.data_length = datalen;
	hdr.obj.oid = oid;
	hdr.obj.cow_oid = cow_oid;
	hdr.obj.offset = offset;

	exec_local_req_cb(&hdr, data, done, arg);
}

static int __sd_read_object(uint64_t oid, char *data, unsigned int datalen,
			    uint64_t offset, uint16_t flags)
{
	struct sd_req hdr;
	int ret;

	sd_init_req(&hdr, SD_OP_READ_OBJ);
	hdr.data_length = datalen;
	hdr.obj.oid = oid;
	hdr.obj.offset = offset;
	hdr.flags = flags;

	ret = exec_local_req(&hdr, data);
	if (ret != SD_RES_SUCCESS)
		sd_err("failed to read object %016" PRIx64 ", %s", oid,
		       sd_strerror(ret));
	return ret;
}

int sd_read_object(uint64_t oid, char *data, unsigned int datalen,
		   uint64_t offset)
{
	return __sd_read_object(oid, data, datalen, offset, 0);
}

int sd_read_object_fwd(uint64_t oid, char *data, unsigned int datalen,
		       uint64_t offset)
{
	return __sd_read_object(oid, data, datalen, offset, SD_FLAG_CMD_FWD);
}

void sd_read_object_async(uint64_t oid, char *data, unsigned int datalen,
			  uint64_t offset, local_req_cb_t done, void *arg)
{
	struct sd_req hdr;

	sd_init_req(&hdr, SD_OP_READ_OBJ);
	hdr.data_length = datalen;
	hdr.obj.oid = oid;
	hdr.obj.offset = offset;

	exec_local_req_cb(&hdr, data, done, arg);
}

int sd_remove_object(uint64_t oid)
{
	struct sd_req hdr;
	int ret;

	sd_init_req(&hdr, SD_OP_REMOVE_OBJ);
	hdr.obj.oid = oid;

	ret = exec_local_req(&hdr, NULL);
	if (ret != SD_RES_SUCCESS)
		sd_err("failed to remove object %016" PRIx64 ", %s", oid,
		       sd_strerror(ret));

	return ret;
}

int sd_dec_object_refcnt(uint64_t data_oid, uint32_t generation,
			 uint32_t refcnt)
{
	struct sd_req hdr;
	int ret;
	uint64_t ledger_oid = data_oid_to_ledger_oid(data_oid);

	sd_debug("%016"PRIx64", %" PRId32 ", %" PRId32,
		 data_oid, generation, refcnt);

	if (generation == 0 && refcnt == 0)
		return sd_remove_object(data_oid);

	sd_init_req(&hdr, SD_OP_DECREF_OBJ);
	hdr.ref.oid = ledger_oid;
	hdr.ref.generation = generation;
	hdr.ref.count = refcnt;
	/*
	 * decrements are always performed in the gateway threads, so it must
	 * avoid the cyclic dependency of workqueue.
	 */
	hdr.flags = SD_FLAG_CMD_FWD;

	ret = exec_local_req(&hdr, NULL);
	if (ret != SD_RES_SUCCESS)
		sd_err("failed to decrement reference %016" PRIx64 ", %s",
		       ledger_oid, sd_strerror(ret));

	return ret;
}
