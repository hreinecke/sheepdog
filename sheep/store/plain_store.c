/*
 * Copyright (C) 2012 Nippon Telegraph and Telephone Corporation.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#include <libgen.h>
#include <sys/mman.h>

#include "sheep_priv.h"

struct store_cache_entry {
	uint64_t oid;
	/*
	 * For an erasure-coded object, a single node can be asked to serve
	 * (or hold) a *different* fragment index of the same oid at
	 * different times -- most visibly when search_erasure_object()'s
	 * broad "ask every node" fallback queries the same peer for two
	 * different indices of one oid in quick succession. oid alone does
	 * not name a unique file in that case; (oid, ec_index) does.
	 */
	uint8_t ec_index;
	struct rb_node node;
	/* In store_cache_lru while in the tree, guarded by store_cache_lock */
	struct list_node lru;
	size_t size;
	void *map;
	char *path;
	int fd;
	/*
	 * Number of outstanding holders. The cache itself (i.e. being
	 * linked into store_cache_root) counts as one holder, so a live,
	 * unremoved entry never drops to 0. Each store_cache_lookup()/
	 * _by_oid() call adds one on behalf of its caller, released via a
	 * matching store_cache_put(); removing the entry from the tree
	 * (store_cache_remove()/_by_oid()) drops the cache's own reference.
	 * Cleanup/free only happens once the count reaches 0, so a
	 * concurrent reader/writer that is still using an entry's fd/map is
	 * never left holding a freed or torn-down entry.
	 */
	refcnt_t refcnt;
	/*
	 * refcnt only keeps this struct itself alive; it says nothing about
	 * the fd/map/path fields, which multiple concurrent holders of the
	 * same entry (e.g. two writers to different offsets of the same
	 * object) all read and mutate. Without this lock, one thread's
	 * store_cache_cleanup() (munmap()+close()) can run concurrently with
	 * another thread's in-flight memcpy() into that same mapping --
	 * observed as a segfault in default_write() once real write
	 * concurrency was enabled. Held across the entire fd-resolve/mmap/
	 * actual-I/O sequence in default_write()/default_read()/
	 * default_exist(), not just around individual field accesses.
	 */
	struct sd_mutex lock;
};

static struct rb_root store_cache_root = RB_ROOT;
/*
 * The entries in the tree, least recently used first. Without a limit the
 * cache would keep every object ever read or written open and mapped, see
 * store_cache_shrink().
 */
static LIST_HEAD(store_cache_lru);
static struct sd_mutex store_cache_lock = SD_MUTEX_INITIALIZER;

static int store_cache_cmp(const struct store_cache_entry *a,
			   const struct store_cache_entry *b)
{
	int cmp = intcmp(a->oid, b->oid);

	if (cmp)
		return cmp;
	return intcmp(a->ec_index, b->ec_index);
}

/* Take entry out of the cache, with store_cache_lock held */
static void store_cache_unlink(struct store_cache_entry *entry)
{
	rb_erase(&entry->node, &store_cache_root);
	RB_CLEAR_NODE(&entry->node);
	list_del(&entry->lru);
	sys->cache_stat.nr_cache_entries--;
}

static void store_cache_cleanup(struct store_cache_entry *entry)
{
	if (entry->map != MAP_FAILED) {
		munmap(entry->map, entry->size);
		entry->map = MAP_FAILED;
	}
	if (entry->fd != -1) {
		close(entry->fd);
		entry->fd = -1;
		sys->cache_stat.nr_close++;
	}
	if (entry->path) {
		free(entry->path);
		entry->path = NULL;
	}
}

/* Releases a reference obtained from store_cache_lookup()/_by_oid(). */
static void store_cache_put(struct store_cache_entry *entry)
{
	if (refcount_dec(&entry->refcnt) == 0) {
		sd_assert(RB_EMPTY_NODE(&entry->node));
		sd_mutex_lock(&entry->lock);
		store_cache_cleanup(entry);
		sd_mutex_unlock(&entry->lock);
		sd_destroy_mutex(&entry->lock);
		free(entry);
	}
}

static struct store_cache_entry *store_cache_lookup_by_oid(uint64_t oid,
							   uint8_t ec_index)
{
	struct store_cache_entry *entry,
		key = { .oid = oid, .ec_index = ec_index };

	sd_mutex_lock(&store_cache_lock);
	entry = rb_search(&store_cache_root, &key, node, store_cache_cmp);
	if (entry) {
		sys->cache_stat.nr_cache_hits++;
		refcount_inc(&entry->refcnt);
		list_move_tail(&entry->lru, &store_cache_lru);
	}
	sd_mutex_unlock(&store_cache_lock);
	return entry;
}

/*
 * Evict the least recently used entries beyond sys->max_store_cache onto
 * 'evicted', with store_cache_lock held; release them with
 * store_cache_release() once it's dropped. Entries in use are skipped:
 * references are only taken under store_cache_lock, so an entry only the
 * cache holds can't be picked up meanwhile.
 */
static void store_cache_shrink(struct list_head *evicted)
{
	struct store_cache_entry *entry, *n;

	if (!sys->max_store_cache)
		return;
	list_for_each_entry_safe(entry, n, &store_cache_lru, lru) {
		if (sys->cache_stat.nr_cache_entries <= sys->max_store_cache)
			break;
		if (refcount_read(&entry->refcnt) != 1)
			continue;
		store_cache_unlink(entry);
		list_add_tail(&entry->lru, evicted);
	}
}

/* Drop the cache's reference to the entries store_cache_shrink() evicted */
static void store_cache_release(struct list_head *evicted)
{
	struct store_cache_entry *entry, *n;

	list_for_each_entry_safe(entry, n, evicted, lru) {
		list_del(&entry->lru);
		store_cache_put(entry);
	}
}

static struct store_cache_entry *store_cache_lookup(uint64_t oid,
						    uint8_t ec_index)
{
	struct store_cache_entry *entry, *new = xzalloc(sizeof(*new));
	LIST_HEAD(evicted);

	if (!new)
		return NULL;
	sd_mutex_lock(&store_cache_lock);
	new->oid = oid;
	new->ec_index = ec_index;
	new->fd = -1;
	new->size = get_store_objsize(oid);
	new->map = MAP_FAILED;
	sd_init_mutex(&new->lock);
	refcount_set(&new->refcnt, 1); /* the cache's own reference */
	entry = rb_insert(&store_cache_root, new, node, store_cache_cmp);
	if (entry) {
		sys->cache_stat.nr_cache_hits++;
		list_move_tail(&entry->lru, &store_cache_lru);
		free(new);
	} else {
		sys->cache_stat.nr_cache_entries++;
		list_add_tail(&new->lru, &store_cache_lru);
		entry = new;
	}
	refcount_inc(&entry->refcnt); /* reference for this caller */
	store_cache_shrink(&evicted);
	sd_mutex_unlock(&store_cache_lock);
	store_cache_release(&evicted);
	return entry;
}

/*
 * Evicts entry from the cache and releases the caller's own reference to
 * it (i.e. the caller must have obtained entry via store_cache_lookup()
 * and must not touch it again afterwards). Cleanup/free is deferred if
 * another thread is concurrently holding its own reference.
 *
 * Concurrent callers can race here for the same oid -- e.g. two writers
 * to an object that doesn't exist yet both look it up, both see it's
 * missing, and both decide to evict it. Re-searching for entry by oid
 * under the lock (rather than erasing unconditionally) makes a second,
 * losing caller a no-op instead of a double rb_erase() on an
 * already-removed node, which corrupts the tree. Comparing by pointer,
 * not just found-or-not, also covers a fresh entry for the same oid
 * having been inserted in the meantime: that one must be left alone.
 */
static void store_cache_remove(struct store_cache_entry *entry)
{
	struct store_cache_entry *found,
		key = { .oid = entry->oid, .ec_index = entry->ec_index };

	sd_mutex_lock(&store_cache_lock);
	found = rb_search(&store_cache_root, &key, node, store_cache_cmp);
	if (found == entry)
		store_cache_unlink(entry);
	sd_mutex_unlock(&store_cache_lock);

	/*
	 * Drop the cache's own reference, but only if this call is the one
	 * that actually evicted it. This caller's own reference (from the
	 * store_cache_lookup() that produced entry) is still outstanding at
	 * this point, so this can never be the one to drop the count to 0.
	 */
	if (found == entry)
		refcount_dec(&entry->refcnt);
	store_cache_put(entry);
}

/*
 * Evicts the entry for oid from the cache, if any, and returns it still
 * holding a reference on the caller's behalf (the cache's own reference
 * is transferred to the caller, so the refcount is unchanged). The
 * caller must release it with store_cache_put() when done -- typically
 * right away, which is safe: cleanup/free is deferred if some other
 * thread still holds a concurrent reference via store_cache_lookup().
 */
static struct store_cache_entry *store_cache_remove_by_oid(uint64_t oid,
							   uint8_t ec_index)
{
	struct store_cache_entry *entry,
		key = { .oid = oid, .ec_index = ec_index };

	sd_mutex_lock(&store_cache_lock);
	entry = rb_search(&store_cache_root, &key, node, store_cache_cmp);
	if (entry)
		store_cache_unlink(entry);
	sd_mutex_unlock(&store_cache_lock);
	return entry;
}

static int get_default_store_path(uint64_t oid, char **path)
{
	return asprintf(path, "%s/%016" PRIx64,
			md_get_object_dir(oid), oid);
}

static int get_default_ec_store_path(uint64_t oid, uint8_t ec_index,
				     char **path)
{
	return asprintf(path, "%s/%016"PRIx64"_%d",
			md_get_object_dir(oid), oid, ec_index);
}

static int get_store_path(uint64_t oid, uint8_t ec_index, char **path)
{
	int ret;

	if (is_erasure_oid(oid)) {
		if (unlikely(ec_index >= SD_MAX_COPIES)) {
			panic("invalid ec_index %d", ec_index);
			errno = EINVAL;
			return -1;
		}
		ret = get_default_ec_store_path(oid, ec_index, path);
	} else
		ret = get_default_store_path(oid, path);
	return ret < 0 ? ret : 0;
}

/*
 * Every writer gets a temporary file of its own.
 *
 * Two writers can legitimately create the same object at the same time; a
 * retried gateway CREATE racing the recovery of that very object, say, or two
 * recovery workers which were handed the same oid.  They write identical data,
 * so whoever renames last wins and the object becomes visible as soon as the
 * first of them is done.  Sharing a single temporary name instead means the
 * second writer finds the file already there and has no way to tell whether
 * the other one has reached its rename() yet.
 */
static int get_store_tmp_path(uint64_t oid, uint8_t ec_index, char **path)
{
	char *tmp_path;
	int ret;

	ret = get_store_path(oid, ec_index, &tmp_path);
	if (ret < 0)
		return ret;

	ret = asprintf(path, "%s.tmp.%d", tmp_path, gettid());
	free(tmp_path);
	return ret < 0 ? ret : 0;
}

static int get_store_stale_path(uint64_t oid, uint32_t epoch, uint8_t ec_index,
				char **path)
{
	return md_get_stale_path(oid, epoch, ec_index, path);
}

static bool default_cache_exist(struct store_cache_entry *entry)
{
	struct stat st;

	if (entry->fd < 0)
		return false;

	/*
	 * A changed inode means the path was atomically
	 * replaced (e.g. an out-of-band repair/restore), not
	 * that nothing is there anymore -- fall through to a
	 * fresh, path-based check instead of reporting the
	 * object missing.
	 */
	if (fstat(entry->fd, &st) < 0 || st.st_nlink == 0)
		return false;
	return true;
}

/*
 * Check if oid is in this nodes (if oid is in the wrong place, it will be moved
 * to the correct one after this call in a MD setup.
 */
bool default_exist(uint64_t oid, uint8_t ec_index)
{
	struct store_cache_entry *entry;
	char *path;
	int ret;

	entry = store_cache_lookup_by_oid(oid, ec_index);
	if (entry) {
		bool exists;

		sd_mutex_lock(&entry->lock);
		exists = default_cache_exist(entry);
		if (!exists)
			store_cache_cleanup(entry);
		sd_mutex_unlock(&entry->lock);
		store_cache_put(entry);
		if (exists)
			return true;
	}
	ret = get_store_path(oid, ec_index, &path);
	if (ret < 0)
		return false;

	if (md_exist(oid, ec_index, path)) {
		free(path);
		return true;
	}
	free(path);
	return false;
}

/* Trim zero blocks of the beginning and end of the object. */
static int default_trim(int fd, uint64_t oid, const struct siocb *iocb,
			uint64_t *poffset, uint32_t *plen)
{
	trim_zero_blocks(iocb->buf, poffset, plen);

	if (iocb->offset < *poffset) {
		sd_debug("discard between %d, %ld, %016" PRIx64, iocb->offset,
			 *poffset, oid);

		if (discard(fd, iocb->offset, *poffset) < 0)
			return -1;
	}

	if (*poffset + *plen < iocb->offset + iocb->length) {
		uint64_t end = iocb->offset + iocb->length;
		uint32_t object_size = get_vdi_object_size(oid_to_vid(oid));
		if (end == get_objsize(oid, object_size))
			/* This is necessary to punch the last block */
			end = round_up(end, getpagesize());
		sd_debug("discard between %ld, %ld, %016" PRIx64, *poffset + *plen,
			 end, oid);

		if (discard(fd, *poffset + *plen, end) < 0)
			return -1;
	}

	return 0;
}

/*
 * Writes to the mapping of an object don't care about O_DSYNC: write
 * back the range written right away for a FUA write, or else just start
 * writing it back.
 */
static int default_msync(struct store_cache_entry *entry, uint64_t offset,
			 uint32_t len, bool fua)
{
	uint64_t start = round_down(offset, getpagesize());

	if (msync((unsigned char *)entry->map + start, offset + len - start,
		  fua ? MS_SYNC : MS_ASYNC) < 0) {
		sd_err("failed to sync object %016"PRIx64", path=%s: %m",
		       entry->oid, entry->path);
		if (fua)
			return err_to_sderr(entry->path, entry->oid, errno);
	}
	return SD_RES_SUCCESS;
}

static int __default_write(struct store_cache_entry *entry,
			   const struct siocb *iocb)
{
	int flags = prepare_iocb(entry->oid, iocb, false),
		ret = SD_RES_SUCCESS;
	ssize_t size;
	uint32_t len = iocb->length;
	uint64_t offset = iocb->offset;
	static bool trim_is_supported = true;

	if (uatomic_is_true(&sys->use_journal) &&
	    unlikely(journal_write_store(entry->oid, iocb->buf, iocb->length,
					 iocb->offset, false))
	    != SD_RES_SUCCESS) {
		sd_err("turn off journaling");
		uatomic_set_false(&sys->use_journal);
		flags |= O_DSYNC;
		sync();
	}

	if (entry->fd >= 0) {
		struct stat st;

		/*
		 * A cached fd can outlive the file it points at: xpwrite()
		 * on such a fd silently succeeds against the orphaned
		 * inode instead of failing, so disk failures would go
		 * undetected. Catch it via nlink before trusting the cache.
		 * nlink == 0 can also mean the path was atomically replaced
		 * (e.g. an out-of-band repair/restore) rather than left
		 * empty, so drop the stale fd/mapping and fall through to
		 * resolve and reopen the path fresh instead of failing
		 * outright -- the md_exist() check below still correctly
		 * fails this if the path is genuinely gone.
		 */
		if (fstat(entry->fd, &st) < 0 || st.st_nlink == 0)
			store_cache_cleanup(entry);
		else
			goto do_mmap;
	}

	if (!entry->path) {
		ret = get_store_path(entry->oid, iocb->ec_index, &entry->path);
		if (ret < 0) {
			entry->path = NULL;
			return SD_RES_NO_MEM;
		}
	}

	/*
	 * Make sure oid is in the right place because oid might be misplaced
	 * in a wrong place, due to 'shutdown/restart with less/more disks' or
	 * any bugs. We need call err_to_sderr() to return EIO if disk is broken
	 */
	if (!md_exist(entry->oid, iocb->ec_index, entry->path))
		return err_to_sderr(entry->path, entry->oid, ENOENT);

	entry->fd = open(entry->path, flags, sd_def_fmode);
	if (unlikely(entry->fd < 0))
		return err_to_sderr(entry->path, entry->oid, errno);

	sys->cache_stat.nr_open++;

do_mmap:
	/* A bogus length from a peer must not crash this sheep */
	if (offset + len > entry->size) {
		sd_err("write beyond object %016"PRIx64": offset %"PRIu64
		       ", len %"PRIu32", size %zu", entry->oid, offset, len,
		       entry->size);
		return SD_RES_INVALID_PARMS;
	}
	/*
	 * Sparse objects (VDI inodes, ledger objects) are created via
	 * xftruncate(), which only sets the logical size without reserving
	 * real disk blocks. Writing into the mmap below without first
	 * guaranteeing blocks for this exact range risks SIGBUS -- not a
	 * catchable I/O error, and fatal to the whole daemon -- the moment
	 * the filesystem actually runs out of space. Reserve the range
	 * synchronously first, so running out of space fails this request
	 * cleanly instead.
	 *
	 * Skip this for a zero-length write (e.g. an empty vid-index range
	 * update): there is nothing to reserve, and fallocate(2) rejects
	 * len == 0 with EINVAL, which would otherwise be misread as a
	 * genuine disk failure and take the whole disk, and this node, down.
	 */
	if (is_sparse_object(entry->oid) && len > 0 &&
	    xfallocate(entry->fd, 0, offset, len) < 0)
		return err_to_sderr(entry->path, entry->oid, errno);

	if (entry->map == MAP_FAILED) {
		entry->map = mmap(NULL, entry->size, PROT_READ | PROT_WRITE,
				  MAP_SHARED, entry->fd, 0);
		if (entry->map == MAP_FAILED)
			sd_warn("Failed to map object %"PRIx64": %m",
				entry->oid);
	}

	if (entry->map != MAP_FAILED) {
		memcpy((unsigned char *)entry->map + offset, iocb->buf, len);
		return default_msync(entry, offset, len, iocb->fua);
	}

	if (trim_is_supported && is_sparse_object(entry->oid)) {
		if (default_trim(entry->fd, entry->oid,
				 iocb, &offset, &len) < 0) {
			trim_is_supported = false;
			offset = iocb->offset;
			len = iocb->length;
		}
	}

	size = xpwrite(entry->fd, iocb->buf, len, offset);
	if (unlikely(size != len)) {
		sd_err("failed to write object %016"PRIx64", path=%s, offset=%"
		       PRId32", size=%"PRId32", result=%zd, %m", entry->oid,
		       entry->path, iocb->offset, iocb->length, size);
		ret = err_to_sderr(entry->path, entry->oid, errno);
	} else if (iocb->fua && fdatasync(entry->fd) < 0) {
		/* The cached fd might have been opened without O_DSYNC */
		sd_err("failed to sync object %016"PRIx64", path=%s: %m",
		       entry->oid, entry->path);
		ret = err_to_sderr(entry->path, entry->oid, errno);
	} else
		ret = SD_RES_SUCCESS;

	return ret;
}

int default_write(uint64_t oid, const struct siocb *iocb)
{
	struct store_cache_entry *entry;
	int ret;

	if (iocb->epoch < sys_epoch()) {
		sd_debug("%"PRIu32" sys q%"PRIu32, iocb->epoch, sys_epoch());
		return SD_RES_OLD_NODE_VER;
	}

	entry = store_cache_lookup(oid, iocb->ec_index);
	if (!entry)
		return SD_RES_NO_MEM;

	sd_mutex_lock(&entry->lock);
	ret = __default_write(entry, iocb);
	sd_mutex_unlock(&entry->lock);

	if (ret != SD_RES_SUCCESS)
		store_cache_remove(entry);
	else
		store_cache_put(entry);
	return ret;
}

static int make_stale_dir(const char *path)
{
	char p[PATH_MAX];

	snprintf(p, PATH_MAX, "%s/.stale", path);
	if (xmkdir(p, sd_def_dmode) < 0) {
		sd_err("%s failed, %m", p);
		return SD_RES_EIO;
	}
	return SD_RES_SUCCESS;
}

static int purge_dir(const char *path)
{
	if (purge_directory(path) < 0)
		return SD_RES_EIO;

	return SD_RES_SUCCESS;
}

static int purge_stale_dir(const char *path)
{
	char p[PATH_MAX];

	snprintf(p, PATH_MAX, "%s/.stale", path);

	if (purge_directory_async(p) < 0)
		return SD_RES_EIO;

	return SD_RES_SUCCESS;
}

int default_cleanup(void)
{
	struct store_cache_entry *entry, *n;
	LIST_HEAD(evicted);
	int ret;

	/*
	 * Empty the cache; dropping its references leaves cleanup/free to
	 * whichever concurrent holder releases the last one.
	 */
	sd_mutex_lock(&store_cache_lock);
	list_for_each_entry_safe(entry, n, &store_cache_lru, lru) {
		store_cache_unlink(entry);
		list_add_tail(&entry->lru, &evicted);
	}
	sd_mutex_unlock(&store_cache_lock);
	store_cache_release(&evicted);

	ret = for_each_obj_path(purge_stale_dir);
	if (ret != SD_RES_SUCCESS)
		return ret;

	return SD_RES_SUCCESS;
}

static int init_vdi_state(uint64_t oid, const char *wd, uint32_t epoch)
{
	int ret;
	struct sd_inode_header *inode = xzalloc(SD_INODE_HEADER_SIZE);
	struct siocb iocb = {
		.epoch = epoch,
		.buf = inode,
		.length = SD_INODE_HEADER_SIZE,
	};

	ret = default_read(oid, &iocb);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to read inode header %016" PRIx64 " %" PRId32
		       "wat %s", oid, epoch, wd);
		goto out;
	}
	add_vdi_state_unordered(oid_to_vid(oid), inode->acl_id,
				inode->nr_copies, vdi_is_snapshot(inode),
				inode->copy_policy, inode->block_size_shift,
				inode->parent_vdi_id);

	if (inode->name[0] == '\0')
		atomic_set_bit(oid_to_vid(oid), sys->vdi_deleted);

	atomic_set_bit(oid_to_vid(oid), sys->vdi_inuse);

	ret = SD_RES_SUCCESS;
out:
	free(inode);
	return ret;
}

static int init_objlist_and_vdi_bitmap(uint64_t oid, const char *wd,
				       uint32_t epoch, uint8_t ec_index,
				       struct vnode_info *vinfo,
				       void *arg)
{
	int ret;
	objlist_cache_insert(oid);

	if (is_vdi_obj(oid)) {
		sd_debug("found the VDI object %016" PRIx64" epoch %"PRIu32
			 " at %s", oid, epoch, wd);
		ret = init_vdi_state(oid, wd, epoch);
		if (ret != SD_RES_SUCCESS)
			return ret;
	}
	return SD_RES_SUCCESS;
}

int default_init(void)
{
	int ret;

	sd_debug("use plain store driver");
	ret = for_each_obj_path(make_stale_dir);
	if (ret != SD_RES_SUCCESS)
		return ret;

	for_each_object_in_stale(init_objlist_and_vdi_bitmap, NULL);

	return for_each_object_in_wd(init_objlist_and_vdi_bitmap, true, NULL);
}

static int default_read_from_path(struct store_cache_entry *entry,
				  const struct siocb *iocb)
{
	int flags = prepare_iocb(entry->oid, iocb, false),
		ret = SD_RES_SUCCESS;
	ssize_t size;

	/*
	 * Open-code default_exists() to avoid livelocking on the
	 * cache entry lock.
	 */
	if (!is_stale_path(entry->path) &&
	    !default_cache_exist(entry)) {
		char *path;

		ret = get_store_path(entry->oid, iocb->ec_index, &path);
		if (ret < 0)
			return SD_RES_NO_OBJ;
		if (!md_exist(entry->oid, iocb->ec_index, path)) {
			/*
			 * Tell a disk that vanished out from under us (its
			 * containing directory is gone, e.g. an unmounted or
			 * failed MD disk) from an object that was simply
			 * never written here -- same distinction
			 * err_to_sderr()'s ENOENT case makes. The former is
			 * a real disk failure: route it through
			 * md_handle_eio() so the disk gets removed from the
			 * MD array and recovery kicks in, instead of
			 * silently and permanently reporting "no object"
			 * for every future read of anything that lived on
			 * that disk.
			 */
			char p[PATH_MAX], *dir;
			struct stat st;

			pstrcpy(p, sizeof(p), path);
			dir = dirname(p);
			if (stat(dir, &st) < 0 && errno == ENOENT)
				ret = md_handle_eio(dir);
			else
				ret = SD_RES_NO_OBJ;
			free(path);
			return ret;
		}

		entry->path = path;
	}
	if (entry->fd < 0) {
		entry->fd = open(entry->path, flags);
		if (entry->fd < 0)
			return err_to_sderr(entry->path, entry->oid, errno);
		sys->cache_stat.nr_open++;
	}
	/* A bogus length from a peer must not crash this sheep */
	if ((uint64_t)iocb->offset + iocb->length > entry->size) {
		sd_err("read beyond object %016"PRIx64": offset %"PRIu32
		       ", len %"PRIu32", size %zu", entry->oid,
		       iocb->offset, iocb->length, entry->size);
		return SD_RES_INVALID_PARMS;
	}
	if (entry->map == MAP_FAILED) {
		entry->map = mmap(NULL, entry->size,
				  PROT_READ | PROT_WRITE, MAP_SHARED,
				  entry->fd, 0);
		if (entry->map == MAP_FAILED)
			sd_warn("Failed to map object %"PRIx64": %m",
				entry->oid);
	}
	if (entry->map != MAP_FAILED) {
		memcpy(iocb->buf, (unsigned char *)entry->map + iocb->offset,
		       iocb->length);
		return SD_RES_SUCCESS;
	}

	size = xpread(entry->fd, iocb->buf, iocb->length, iocb->offset);
	if (size < 0) {
		sd_err("failed to read object %016"PRIx64", path=%s, offset=%"
		       PRId32", size=%"PRId32", result=%zd, %m",
		       entry->oid, entry->path,
		       iocb->offset, iocb->length, size);
		ret = err_to_sderr(entry->path, entry->oid, errno);
	}
	if (ret != SD_RES_SUCCESS) {
		close(entry->fd);
		entry->fd = -1;
		sys->cache_stat.nr_close++;
	}
	return ret;
}

int default_read(uint64_t oid, const struct siocb *iocb)
{
	struct store_cache_entry *entry = store_cache_lookup(oid,
							     iocb->ec_index);
	int ret;

	if (!entry)
		return SD_RES_NO_MEM;

	sd_mutex_lock(&entry->lock);

	if (entry->fd >= 0) {
		struct stat st;
		if (fstat(entry->fd, &st) < 0 || st.st_nlink == 0)
			/*
			 * The path's inode changed (e.g. an out-of-band
			 * repair/restore replaced the file) rather than
			 * having nothing left there at all. Drop the stale
			 * fd/mapping and let the path be freshly resolved
			 * and re-opened below instead of treating a live
			 * replacement as a missing object -- default_exist()
			 * in default_read_from_path() still correctly fails
			 * this if the path is genuinely gone.
			 */
			store_cache_cleanup(entry);
	}
	if (entry->fd == -1) {
		ret = get_store_path(oid, iocb->ec_index, &entry->path);
		if (ret < 0) {
			sd_mutex_unlock(&entry->lock);
			store_cache_remove(entry);
			return SD_RES_NO_MEM;
		}
	}
	ret = default_read_from_path(entry, iocb);

	/*
	 * If the request is against the older epoch, try to read from
	 * the stale directory
	 */
	if (ret == SD_RES_NO_OBJ &&
	    (iocb->wildcard ||
	     (0 < iocb->epoch && iocb->epoch < sys_epoch()))) {
		store_cache_cleanup(entry);
		ret = get_store_stale_path(entry->oid, iocb->epoch,
					   iocb->ec_index, &entry->path);
		if (ret == SD_RES_SUCCESS)
			ret = default_read_from_path(entry, iocb);
		sd_mutex_unlock(&entry->lock);
		store_cache_remove(entry);
		return ret;
	}
	sd_mutex_unlock(&entry->lock);
	store_cache_put(entry);
	return ret;
}

/*
 * Two concurrent local writes that both see oid as not-yet-created (e.g.
 * two unaligned partial writes landing in the same not-yet-written data
 * object) both arrive here with create=true. Previously this evicted
 * (rather than looked up) the cache entry, so the two callers never
 * shared anything to serialize on: they raced on the same fixed
 * tmp-file path, and whichever finished last silently recreated the
 * whole object from an empty temporary file, wiping out everything the
 * other had just written outside of its own offset/length.
 *
 * Looking the entry up instead keeps it in store_cache_root (indexed by
 * oid, so every concurrent caller for the same oid gets the same
 * entry), and holding entry->lock across the whole operation makes the
 * second caller block until the first is done. Re-checking existence
 * once inside the lock lets that second caller detect it lost the race
 * and fall through to a plain write into the now-existing object
 * instead of recreating it.
 */
/*
 * Creating an object which exists already, through another node or
 * another request of ours: only write what was written to it, not the
 * data of the parent of a clone it was to be created from (see struct
 * siocb), lest that overwrites data the other creator wrote.
 */
static int default_write_existing(struct store_cache_entry *entry,
				  const struct siocb *iocb)
{
	struct siocb wiocb = *iocb;
	size_t obj_size;
	char *buf;
	int ret;

	if (iocb->cow) {
		wiocb.buf = (char *)iocb->buf +
			(iocb->cow_offset - iocb->offset);
		wiocb.offset = iocb->cow_offset;
		wiocb.length = iocb->cow_length;
		return __default_write(entry, &wiocb);
	}

	/*
	 * An inode is created with the data up to its last byte which isn't
	 * zero only (see create_inode_object()), the rest of a new object
	 * reads as zeros.  So does it of one which exists already, like left
	 * from a creation which failed.
	 */
	obj_size = get_objsize(entry->oid,
			       get_vdi_object_size(oid_to_vid(entry->oid)));
	if (!is_vdi_obj(entry->oid) || iocb->offset ||
	    iocb->length >= obj_size)
		return __default_write(entry, &wiocb);

	buf = xzalloc(obj_size);
	memcpy(buf, iocb->buf, iocb->length);
	wiocb.buf = buf;
	wiocb.length = obj_size;
	ret = __default_write(entry, &wiocb);
	free(buf);
	return ret;
}

int default_create_and_write(uint64_t oid, const struct siocb *iocb)
{
	struct store_cache_entry *entry = store_cache_lookup(oid,
							     iocb->ec_index);
	char *path, *tmp_path = NULL, *dir;
	int flags, ret, fd = -1;
	uint32_t len = iocb->length;
	uint32_t object_size = 0;
	size_t obj_size;
	uint64_t offset = iocb->offset;

	if (!entry)
		return SD_RES_NO_MEM;

	sd_debug("%016"PRIx64, oid);

	sd_mutex_lock(&entry->lock);
	ret = get_store_path(oid, iocb->ec_index, &path);
	if (ret < 0) {
		sd_mutex_unlock(&entry->lock);
		store_cache_put(entry);
		return SD_RES_NO_MEM;
	}
	if (entry->path) {
		if (strcmp(entry->path, path)) {
			sd_err("object %016"PRIx64" dropping stale path", oid);
			free(entry->path);
			entry->path = path;
		} else {
			free(path);
			path = NULL;
		}
	} else {
		entry->path = path;
		path = NULL;
	}

	if (md_exist(oid, iocb->ec_index, entry->path)) {
		ret = default_write_existing(entry, iocb);
		goto out_unlock;
	}

	flags = prepare_iocb(oid, iocb, true);

	ret = get_store_tmp_path(oid, iocb->ec_index, &tmp_path);
	if (ret < 0) {
		ret = SD_RES_NO_MEM;
		goto out_unlock;
	}

	if (uatomic_is_true(&sys->use_journal) &&
	    journal_write_store(oid, iocb->buf, iocb->length,
				iocb->offset, true)
	    != SD_RES_SUCCESS) {
		sd_err("turn off journaling");
		uatomic_set_false(&sys->use_journal);
		flags |= O_SYNC;
		sync();
	}

	fd = open(tmp_path, flags, sd_def_fmode);
	if (fd < 0) {
		sd_err("failed to open %s: %m", tmp_path);
		ret = err_to_sderr(entry->path, oid, errno);
		goto out_free;
	}

	obj_size = get_store_objsize(oid);
	trim_zero_blocks(iocb->buf, &offset, &len);

	object_size = get_vdi_object_size(oid_to_vid(oid));

	if (offset != 0 || len != get_objsize(oid, object_size)) {
		if (is_sparse_object(oid))
			ret = xftruncate(fd, obj_size);
		else
			ret = prealloc(fd, obj_size);
		if (ret < 0) {
			close(fd);
			ret = err_to_sderr(entry->path, oid, errno);
			if (unlink(tmp_path) != 0)
				sd_err("failed to unlink %s: %m", tmp_path);
			goto out_failed;
		}
	}

	ret = xpwrite(fd, iocb->buf, len, offset);
	if (ret != len) {
		close(fd);
		sd_err("failed to write object. %m");
		ret = err_to_sderr(entry->path, oid, errno);
		if (unlink(tmp_path) != 0)
			sd_err("failed to unlink %s: %m", tmp_path);
		goto out_failed;
	}
	close(fd);

	/*
	 * Re-check right before committing: two writers targeting different,
	 * non-overlapping regions of the same not-yet-existing object (e.g.
	 * two NVMe write commands landing in the same never-before-touched
	 * sheepdog object) can both reach here with md_exist() having been
	 * false for both at entry. Each built its own tmp file via its own
	 * xftruncate()+xpwrite() of just its own region (the rest left
	 * sparse-zero) -- fine when both writers have identical data (the
	 * scenario get_store_tmp_path()'s per-writer tmp name is designed
	 * for), but renaming either of *these* tmp files over the other's
	 * already-renamed one would silently discard whichever region that
	 * other writer already committed. If the object now exists, someone
	 * else won; fall through to a targeted write of just our own region
	 * against the real file instead of clobbering it.
	 */
	if (md_exist(oid, iocb->ec_index, entry->path)) {
		if (unlink(tmp_path) != 0)
			sd_err("failed to unlink %s: %m", tmp_path);
		ret = default_write_existing(entry, iocb);
		goto out_free;
	}

	ret = rename(tmp_path, entry->path);
	if (ret < 0) {
		sd_err("failed to rename %s to %s: %m",
		       tmp_path, entry->path);
		ret = err_to_sderr(entry->path, oid, errno);
		if (unlink(tmp_path) != 0)
			sd_err("failed to unlink %s: %m", tmp_path);
		goto out_failed;
	}
	if (uatomic_is_true(&sys->use_journal) ||
	    (sys->nosync && !iocb->fua)) {
		objlist_cache_insert(oid);
		ret = SD_RES_SUCCESS;
		goto out_unlock;
	}

	/* dirname() may modify its argument, and tmp_path is longer than path */
	pstrcpy(tmp_path, strlen(tmp_path) + 1, entry->path);
	dir = dirname(tmp_path);
	fd = open(dir, O_DIRECTORY | O_RDONLY);
	if (fd < 0) {
		sd_err("failed to open directory %s: %m", dir);
		ret = err_to_sderr(entry->path, oid, errno);
		goto out_failed;
	}
	if (fsync(fd) != 0) {
		sd_err("failed to write directory %s: %m", dir);
		ret = err_to_sderr(entry->path, oid, errno);
		close(fd);
		if (unlink(entry->path) != 0)
			sd_err("failed to unlink %s: %m", entry->path);
		goto out_failed;
	}
	close(fd);
	objlist_cache_insert(oid);
	ret = SD_RES_SUCCESS;
out_failed:
	if (ret != SD_RES_SUCCESS) {
		free(entry->path);
		entry->path = NULL;
	}
out_free:
	free(tmp_path);
out_unlock:
	sd_mutex_unlock(&entry->lock);
	store_cache_put(entry);

	return ret;
}

int default_link(uint64_t oid, uint32_t tgt_epoch)
{
	/* default_link() is only ever used for non-erasure objects. */
	struct store_cache_entry *entry = store_cache_lookup(oid, 0);
	char *path, *stale_path;
	int ret;

	if (!entry)
		return SD_RES_NO_MEM;

	sd_mutex_lock(&entry->lock);

	sd_debug("try link %016"PRIx64" from snapshot with epoch %d", oid,
		 tgt_epoch);

	ret = get_default_store_path(oid, &path);
	if (ret < 0) {
		ret = SD_RES_NO_MEM;
		goto out_unlock;
	}
	ret = get_store_stale_path(oid, tgt_epoch, 0, &stale_path);
	if (ret != SD_RES_SUCCESS) {
		sd_warn("get stale path for %016"PRIx64" failed, %s",
			oid, sd_strerror(ret));
		goto out;
	}
	sd_debug("link %016"PRIx64" from %s to %s", oid, stale_path, path);
	if (link(stale_path, path) < 0) {
		/*
		 * Recovery thread and main thread might try to recover the
		 * same object and we might get EEXIST in such case.
		 */
		if (errno == EEXIST)
			ret = SD_RES_VDI_EXIST;
		else {
			sd_debug("failed to link from %s to %s, %m",
				 stale_path, path);
			ret = err_to_sderr(path, oid, errno);
		}
	}
	free(stale_path);
out:
	free(path);
out_unlock:
	sd_mutex_unlock(&entry->lock);
	store_cache_put(entry);
	return ret;
}

/*
 * For replicated object, if any of the replica belongs to this node, we
 * consider it not stale.
 *
 * For erasure coded object, since every copy is unique and if it migrates to
 * other node(index gets changed even it has some other copy belongs to it)
 * because of hash ring changes, we consider it stale.
 */
static bool oid_stale(uint64_t oid, int ec_index, struct vnode_info *vinfo)
{
	uint32_t i, nr_copies;
	const struct sd_vnode *v;
	bool ret = true;
	const struct sd_vnode *obj_vnodes[SD_MAX_COPIES];

	nr_copies = get_obj_copy_number(oid, vinfo->nr_zones);
	oid_to_vnodes(oid, &vinfo->vroot, nr_copies, obj_vnodes);
	for (i = 0; i < nr_copies; i++) {
		v = obj_vnodes[i];
		if (v && vnode_is_local(v)) {
			if (ec_index < SD_MAX_COPIES) {
				if (i == ec_index)
					ret = false;
			} else {
				ret = false;
			}
			break;
		}
	}

	return ret;
}

static int move_object_to_stale_dir(uint64_t oid, const char *wd,
				    uint32_t epoch, uint8_t ec_index,
				    struct vnode_info *vinfo, void *arg)
{
	struct store_cache_entry *entry;
	char *path, *stale_path;
	uint32_t tgt_epoch = *(uint32_t *)arg;
	int ret;

	/* ec_index from md.c is reliable so we can directly use it */
	if (ec_index < SD_MAX_COPIES) {
		ret = get_default_ec_store_path(oid, ec_index, &path);
		if (ret < 0)
			return SD_RES_NO_MEM;
		ret = asprintf(&stale_path, "%s/.stale/%016"PRIx64"_%d.%"PRIu32,
			       md_get_object_dir(oid), oid, ec_index,
			       tgt_epoch);
	} else {
		ret = get_default_store_path(oid, &path);
		if (ret <  0)
			return SD_RES_NO_MEM;
		ret = asprintf(&stale_path, "%s/.stale/%016"PRIx64".%"PRIu32,
			       md_get_object_dir(oid), oid, tgt_epoch);
	}
	if (ret < 0) {
		free(path);
		return SD_RES_NO_MEM;
	}
	if (unlikely(rename(path, stale_path)) < 0) {
		sd_err("failed to move stale object %" PRIX64 " to %s, %m", oid,
		       path);
		free(path);
		free(stale_path);
		return SD_RES_EIO;
	}

	/*
	 * The rename leaves any cached fd for this oid pointing at the
	 * renamed (still perfectly valid, nlink > 0) inode, so
	 * default_exist()'s cache fast path would keep reporting the
	 * object present at the live path. That makes recovery's
	 * "already recovered" check (sd_store->exist()) skip objects
	 * that were actually just moved to .stale, leaving them
	 * under-replicated. Drop the cache entry so exist() falls back
	 * to checking the live path on disk.
	 */
	entry = store_cache_remove_by_oid(oid, ec_index);
	if (entry)
		store_cache_put(entry);

	sd_debug("moved object %016"PRIx64, oid);
	free(path);
	free(stale_path);
	return SD_RES_SUCCESS;
}

static int check_stale_objects(uint64_t oid, const char *wd, uint32_t epoch,
			       uint8_t ec_index, struct vnode_info *vinfo,
			       void *arg)
{
	if (oid_stale(oid, ec_index, vinfo))
		return move_object_to_stale_dir(oid, wd, 0, ec_index,
						NULL, arg);

	return SD_RES_SUCCESS;
}

int default_update_epoch(uint32_t epoch)
{
	sd_assert(epoch);
	return for_each_object_in_wd(check_stale_objects, false, &epoch);
}

int default_format(void)
{
	sd_debug("try get a clean store");
	return for_each_obj_path(purge_dir);
}

/*
 * Drop the cache entries of oid, closing its fds and unmapping it once
 * nobody uses them any more. Nothing evicts entries otherwise, so the
 * cache keeps whatever was read or written of an object mapped until
 * the object is removed.
 */
void default_forget_object(uint64_t oid)
{
	for (int ec_index = 0; ec_index < SD_MAX_COPIES; ec_index++) {
		struct store_cache_entry *entry =
			store_cache_remove_by_oid(oid, ec_index);

		if (entry)
			store_cache_put(entry);
	}
}

int default_remove_object(uint64_t oid, uint8_t ec_index)
{
	struct store_cache_entry *entry = store_cache_remove_by_oid(oid,
								   ec_index);
	char *path = NULL;
	int ret;

	if (uatomic_is_true(&sys->use_journal))
		journal_remove_object(oid);

	if (entry) {
		path = entry->path;
		entry->path = NULL;
		store_cache_put(entry);
	}
	if (!path) {
		ret = get_store_path(oid, ec_index, &path);
		if (ret < 0)
			return SD_RES_NO_MEM;
	}

	if (unlink(path) < 0) {
		if (errno == ENOENT) {
			free(path);
			return SD_RES_NO_OBJ;
		}

		sd_err("failed, %s, %m", path);
		free(path);
		return SD_RES_EIO;
	}

	free(path);
	return SD_RES_SUCCESS;
}

#define SHA1NAME "user.obj.sha1"

static int get_object_sha1(const char *path, uint8_t *sha1)
{
	if (getxattr(path, SHA1NAME, sha1, SHA1_DIGEST_SIZE)
	    != SHA1_DIGEST_SIZE) {
		if (errno == ENODATA)
			sd_debug("sha1 is not cached yet, %s", path);
		else
			sd_err("fail to get xattr, %s", path);
		return -1;
	}

	return 0;
}

static int set_object_sha1(const char *path, const uint8_t *sha1)
{
	int ret;

	ret = setxattr(path, SHA1NAME, sha1, SHA1_DIGEST_SIZE, 0);
	if (ret < 0)
		sd_err("fail to set sha1, %s", path);

	return ret;
}

/*
 * Hash a stale/historical-epoch snapshot of oid, read through a private,
 * uncached fd.
 *
 * Recovery's epoch-scan loop calls us to check old .stale/ snapshots while
 * hunting for a matching local epoch to link from. Sharing the oid-keyed
 * store_cache_entry for that would be actively dangerous: a concurrent
 * default_exist()/default_write() on the very same oid could see the
 * .stale/ file's fd cached as if it were the live object, and freeing the
 * shared entry here (to undo that) races any other thread still holding
 * the same entry pointer -- rb_erase()ing or closing it twice crashes or
 * corrupts the cache. A stale-epoch lookup is rare (recovery-only) and
 * gains nothing from the fd cache, so just don't touch the shared entry.
 */
static int get_hash_stale(uint64_t oid, uint32_t epoch, uint8_t *sha1,
			  const char *path, bool is_readonly_obj)
{
	struct siocb iocb = { .epoch = epoch };
	int ret, fd, flags = prepare_iocb(oid, &iocb, false);
	ssize_t size;
	void *buf;
	uint32_t length;

	if (is_readonly_obj && get_object_sha1(path, sha1) == 0) {
		sd_debug("use cached sha1 digest %s", sha1_to_hex(sha1));
		return SD_RES_SUCCESS;
	}

	length = get_store_objsize(oid);
	ret = posix_memalign((void **)&buf, getpagesize(), length);
	if (ret)
		return SD_RES_NO_MEM;

	fd = open(path, flags);
	if (fd < 0) {
		ret = err_to_sderr(path, oid, errno);
		free(buf);
		return ret;
	}

	size = xpread(fd, buf, length, 0);
	ret = size < 0 ? err_to_sderr(path, oid, errno) : SD_RES_SUCCESS;
	close(fd);
	if (ret != SD_RES_SUCCESS) {
		free(buf);
		return ret;
	}

	get_buffer_sha1(buf, length, sha1);
	free(buf);

	sd_debug("the message digest of %016"PRIx64" at epoch %d is %s", oid,
		 epoch, sha1_to_hex(sha1));

	if (is_readonly_obj)
		set_object_sha1(path, sha1);

	return SD_RES_SUCCESS;
}

int default_get_hash(uint64_t oid, uint32_t epoch, uint8_t *sha1)
{
	struct store_cache_entry *entry;
	int ret;
	void *buf;
	struct siocb iocb = {};
	uint32_t length;
	bool is_readonly_obj = oid_is_readonly(oid);

	if (!default_exist(oid, 0)) {
		char *path;

		ret = get_store_stale_path(oid, epoch, 0, &path);
		if (ret == SD_RES_SUCCESS && access(path, F_OK) < 0) {
			ret = SD_RES_EIO;
			if (errno == ENOENT)
				ret = SD_RES_NO_OBJ;
		}
		if (ret != SD_RES_SUCCESS) {
			free(path);
			return ret;
		}
		ret = get_hash_stale(oid, epoch, sha1, path, is_readonly_obj);
		free(path);
		return ret;
	}

	/* default_get_hash() is only ever used for non-erasure objects. */
	entry = store_cache_lookup(oid, 0);
	if (!entry)
		return SD_RES_NO_MEM;

	sd_mutex_lock(&entry->lock);
	if (!entry->path) {
		ret = get_default_store_path(oid, &entry->path);
		if (ret < 0) {
			entry->path = NULL;
			ret = SD_RES_NO_MEM;
			goto out_unlock;
		}
	}

	if (is_readonly_obj) {
		if (get_object_sha1(entry->path, sha1) == 0) {
			sd_debug("use cached sha1 digest %s",
				 sha1_to_hex(sha1));
			ret = SD_RES_SUCCESS;
			goto out_unlock;
		}
	}

	length = get_store_objsize(oid);
	ret = posix_memalign((void **)&buf, getpagesize(), length);
	if (ret) {
		ret = SD_RES_NO_MEM;
		goto out_unlock;
	}

	iocb.epoch = epoch;
	iocb.buf = buf;
	iocb.length = length;

	ret = default_read_from_path(entry, &iocb);
	if (ret != SD_RES_SUCCESS)
		goto out_unlock;

	get_buffer_sha1(buf, length, sha1);
	free(buf);

	sd_debug("the message digest of %016"PRIx64" at epoch %d is %s", oid,
		 epoch, sha1_to_hex(sha1));

	if (is_readonly_obj)
		set_object_sha1(entry->path, sha1);
out_unlock:
	sd_mutex_unlock(&entry->lock);
	if (ret != SD_RES_SUCCESS)
		store_cache_remove(entry);
	else
		store_cache_put(entry);
	return ret;
}

/* Move all objects to the stale directory, as objects of the epoch */
int default_purge_obj(uint32_t epoch)
{
	return for_each_object_in_wd(move_object_to_stale_dir, true, &epoch);
}

static struct store_driver plain_store = {
	.id = PLAIN_STORE,
	.name = "plain",
	.init = default_init,
	.exist = default_exist,
	.create_and_write = default_create_and_write,
	.write = default_write,
	.read = default_read,
	.link = default_link,
	.update_epoch = default_update_epoch,
	.cleanup = default_cleanup,
	.format = default_format,
	.remove_object = default_remove_object,
	.forget_object = default_forget_object,
	.get_hash = default_get_hash,
	.purge_obj = default_purge_obj,
};

add_store_driver(plain_store);
