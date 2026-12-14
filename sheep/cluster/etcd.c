/*
 * Copyright (C) 2025 Hannes Reinecke, SUSE
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <netdb.h>
#include <pthread.h>
#include <semaphore.h>

#include "cluster.h"
#include "config.h"
#include "sheep.h"
#include "event.h"
#include "work.h"
#include "json.h"
#include "etcd/client.h"

#define SESSION_TIMEOUT 30		/* seconds */

#define DEFAULT_BASE "sheepdog/"
#define MEMBER_ZNODE "member/"
#define CLUSTER_ZNODE "cluster/"
#define LOCK_ZNODE "lock/"
#define SEQ_ZNODE "seq/"
#define EV_ZNODE "events"
#define QUEUE_POS_ZNODE "queue_pos/"

static int etcd_timeout = SESSION_TIMEOUT;

#define WAIT_TIME	1		/* second */

enum etcd_event_type {
	EVENT_JOIN = 1,
	EVENT_ACCEPT,
	EVENT_LEAVE,
	EVENT_BLOCK,
	EVENT_UNBLOCK,
	EVENT_NOTIFY,
	EVENT_UPDATE_NODE,
	EVENT_UNKNOWN,
};

const char *etcd_event_names[] = {
	[EVENT_JOIN] = "join",
	[EVENT_ACCEPT] = "accept",
	[EVENT_LEAVE] = "leave",
	[EVENT_BLOCK] = "block",
	[EVENT_UNBLOCK] = "unblock",
	[EVENT_NOTIFY] = "notify",
	[EVENT_UPDATE_NODE] = "update-node",
};

enum etcd_status_type {
	STATUS_INIT,
	STATUS_JOIN,
	STATUS_ACCEPT,
	STATUS_LEAVE,
	STATUS_KILLED,
	STATUS_INVALID,
};

const char *etcd_status_names[] = {
	[STATUS_INIT] = "init",
	[STATUS_JOIN] = "join",
	[STATUS_ACCEPT] = "accept",
	[STATUS_LEAVE] = "leave",
	[STATUS_KILLED] = "killed",
	[STATUS_INVALID] = "invalid",
};

struct etcd_node {
	struct list_node list;
	struct rb_node rb;
	struct etcd_ctx *ctx;
	/*
	 * etcd create revision of the node's 'addr' key, used to order the
	 * nodes for master election; 0 if the node is not registered.  The
	 * key is attached to the node's lease, so a restarted node gets a new,
	 * higher revision, and all sheep agree on the order.
	 */
	int64_t order;
	char node_id[MAX_NODE_STR_LEN];
	struct sd_node node;
	enum etcd_status_type status;
	bool is_master;
	bool is_fallback;
};

struct etcd_block_node {
	struct list_node list;
	char node_id[MAX_NODE_STR_LEN];
	struct etcd_node *node;
	bool callbacked;
};

/*
 * A key/value pair received by the watcher thread, queued up for the main
 * thread.  This is a private copy of 'struct etcd_kv'; the original is owned
 * by the watcher and freed as soon as the callback returns.
 */
struct etcd_event {
	struct list_node list;
	char *key;
	char *value;
	size_t value_len;
	int64_t create_revision;
	int64_t mod_revision;
	bool deleted;
};


struct etcd_cluster_info {
	uint8_t proto_ver;
	uint8_t disable_recovery;
	int16_t nr_nodes;
	uint32_t epoch;
	uint64_t ctime;
	uint16_t flags;
	uint8_t nr_copies;
	uint8_t copy_policy;
	enum sd_status status : 8;
	uint8_t block_size_shift;
	uint8_t default_store[STORE_LEN];
};

static struct sd_mutex etcd_block_mutex = SD_MUTEX_INITIALIZER;
static LIST_HEAD(etcd_block_list);
static struct sd_mutex etcd_node_mutex = SD_MUTEX_INITIALIZER;
static struct rb_root etcd_node_root = RB_ROOT;
static struct etcd_cluster_info etcd_cinfo = {};
static struct sd_mutex etcd_event_mutex = SD_MUTEX_INITIALIZER;
static LIST_HEAD(etcd_event_list);
static int etcd_efd = -1;

struct etcd_lock_entry {
	struct rb_node rb;
	uint32_t lock_id;
	uint32_t lock_tag;
	sem_t wait_wakeup;
	bool current;
	char key[MAX_NODE_STR_LEN];
};

static enum etcd_status_type etcd_status_from_string(const char *str)
{
	for (int i = 0; i < ARRAY_SIZE(etcd_status_names); i++) {
		if (!etcd_status_names[i])
			continue;
		if (!strcmp(etcd_status_names[i], str))
			return i;
	}
	return STATUS_INVALID;
}

static struct rb_root etcd_lock_tree = RB_ROOT;
static struct sd_mutex etcd_lock_mutex = SD_MUTEX_INITIALIZER;

static int etcd_node_cmp(const struct etcd_node *a, const struct etcd_node *b)
{
	return strcmp(a->node_id, b->node_id);
}

static struct etcd_node this_node;
static struct etcd_ctx *this_ctx;

static inline bool etcd_node_exists(struct etcd_ctx *ctx, const char *node_id)
{
	char path[1024];
	struct etcd_kv *kvs;
	int rc;

	snprintf(path, sizeof(path),
		 DEFAULT_BASE MEMBER_ZNODE "%s/",
		 node_id);
	rc = etcd_kv_range(ctx, path, &kvs);
	etcd_kv_free(kvs, rc);
	if (rc > 0)
		return true;
	return false;
}

static inline int etcd_node_delete(struct etcd_node *node)
{
	char key[1024];

	snprintf(key, sizeof(key), DEFAULT_BASE MEMBER_ZNODE "%s/",
		 node->node_id);
	return etcd_kv_delete(node->ctx, key);
}

static inline int etcd_cluster_delete(struct etcd_ctx *ctx)
{
	char key[256];

	strcpy(key, DEFAULT_BASE);
	strcat(key, CLUSTER_ZNODE);
	return etcd_kv_delete(ctx, key);
}

static int etcd_node_set_int_attr(struct etcd_node *node, const char *attr,
				  unsigned long num)
{
	char key[1024], val[MAX_NODE_STR_LEN];
	size_t len;

	len = snprintf(val, sizeof(val), "%lu", num);
	snprintf(key, sizeof(key), DEFAULT_BASE MEMBER_ZNODE "%s/%s",
		 node->node_id, attr);
	return etcd_kv_new(node->ctx, key, val, len);
}

static int etcd_node_update_int_attr(struct etcd_node *node, const char *attr,
				     unsigned long old, unsigned long new)
{
	char key[1024], old_val[256], new_val[256], cur_val[256];
	int rc;

	snprintf(old_val, sizeof(old_val), "%lu", old);
	snprintf(new_val, sizeof(new_val), "%lu", new);
	snprintf(key, sizeof(key), DEFAULT_BASE MEMBER_ZNODE "%s/%s",
		 node->node_id, attr);
	rc = etcd_kv_txn_update(node->ctx, key, old_val, new_val,
				cur_val, sizeof(cur_val));
	if (!rc && strcmp(new_val, cur_val))
		rc = -EKEYREJECTED;
	return rc;
}

static int etcd_node_set_addr(struct etcd_node *node, const char *attr)
{
	char key[1024], val[MAX_NODE_STR_LEN];
	size_t len;

	if (!strcmp(attr, "addr")) {
		const char *addr = node_to_str(&node->node);

		strcpy(val, addr);
		len = strlen(val);
	} else if (!strcmp(attr, "io_addr")) {
		uint8_t empty_addr[16] = {};
		const char *addr = io_node_to_str(&node->node);

		if (!memcmp(node->node.nid.io_addr, empty_addr,
			   sizeof(empty_addr)))
			return 0;
		strcpy(val, addr);
		len = strlen(val);
	} else if (!strcmp(attr, "type")) {
		strcpy(val, transport_type_to_str(node->node.nid.type));
		len = strlen(val);
	} else if (!strcmp(attr, "io_type")) {
		strcpy(val, transport_type_to_str(node->node.nid.io_type));
		len = strlen(val);
	} else if (!strcmp(attr, "status")) {
		strcpy(val, etcd_status_names[node->status]);
		len = strlen(val);
	} else
		return -EINVAL;

	snprintf(key, sizeof(key), DEFAULT_BASE MEMBER_ZNODE "%s/%s",
		node->node_id, attr);
	return etcd_kv_new(node->ctx, key, val, len);
}

#ifdef HAVE_DISKVNODES
static int etcd_node_disk_upload(struct etcd_node *node,
				 struct disk_info *di, int disk_num)
{
	char key[1024], val[MAX_NODE_STR_LEN];
	size_t len;
	int ret;

	len = snprintf(val, sizeof(val), "%" PRIu64, di->disk_id);
	snprintf(key, sizeof(key),
		 DEFAULT_BASE MEMBER_ZNODE "%s/disks/%d/disk_id",
		 node->node_id, disk_num);
	ret = etcd_kv_new(node->ctx, key, val, len);
	if (ret < 0)
		return ret;
	len = snprintf(val, sizeof(val), "%" PRIu64, di->disk_space);
	snprintf(key, sizeof(key),
		 DEFAULT_BASE MEMBER_ZNODE "%s/disks/%d/disk_space",
		 node->node_id, disk_num);
	return etcd_kv_new(node->ctx, key, val, len);
}

static int etcd_node_disk_update(struct etcd_node *node,
				 struct disk_info *new_di, int disk_num)
{
	struct disk_info *old_di = &node->node.disks[disk_num];
	char key[1024], old[256], new[256], cur[256];
	int ret;

	snprintf(old, sizeof(old), "%" PRIu64, old_di->disk_id);
	snprintf(new, sizeof(new), "%" PRIu64, new_di->disk_id);
	snprintf(key, sizeof(key),
		 DEFAULT_BASE MEMBER_ZNODE "%s/disks/%d/disk_id",
		 node->node_id, disk_num);
	ret = etcd_kv_txn_update(node->ctx, key, old, new,
				 cur, sizeof(cur));
	if (ret < 0)
		return ret;
	if (strcmp(new, cur))
		return -EKEYREJECTED;
	memset(cur, 0, sizeof(cur));
	snprintf(old, sizeof(old), "%" PRIu64, old_di->disk_space);
	snprintf(new, sizeof(new), "%" PRIu64, new_di->disk_space);
	snprintf(key, sizeof(key),
		 DEFAULT_BASE MEMBER_ZNODE "%s/disks/%d/disk_space",
		 node->node_id, disk_num);
	ret = etcd_kv_txn_update(node->ctx, key, old, new,
				 cur, sizeof(cur));
	if (!ret && strcmp(new, cur))
		ret = -EKEYREJECTED;
	return ret;
}
#endif

#define ETCD_UPDATE_NODE_INT(t, n, a)		\
	do { \
		if ((t)->node.a != (n)->a) {		\
			rc = etcd_node_update_int_attr(t, #a,	\
				(t)->node.a, (n)->a); \
			if (rc) return rc;			\
			(t)->node.a = (n)->a;		\
		}						\
	} while (false)

static inline int etcd_node_upload(void)
{
	int rc;
#ifdef HAVE_DISKVNODES
	int i;
#endif

	rc = etcd_node_set_addr(&this_node, "addr");
	if (rc) goto err;
	rc = etcd_node_set_addr(&this_node, "type");
	if (rc) goto err;
	rc = etcd_node_set_addr(&this_node, "io_addr");
	if (rc) goto err;
	rc = etcd_node_set_addr(&this_node, "io_type");
	if (rc) goto err;
	rc = etcd_node_set_addr(&this_node, "status");
	if (rc) goto err;
	rc = etcd_node_set_int_attr(&this_node, "zone",
				    this_node.node.zone);
	if (rc) goto err;
	rc = etcd_node_set_int_attr(&this_node, "nr_vnodes",
				    this_node.node.nr_vnodes);
	if (rc) goto err;
	rc = etcd_node_set_int_attr(&this_node, "space",
				    this_node.node.space);
	if (rc) goto err;
#ifdef HAVE_DISKVNODES
	for (i = 0; i < DISK_MAX; i++) {
		struct disk_info *di = &this_node.node.disks[i];

		if (!di->disk_id)
			continue;
		rc = etcd_node_disk_upload(&this_node, di, i);
		if (rc < 0)
			goto err;
	}
#endif
	return 0;
err:
	etcd_node_delete(&this_node);
	return rc;
}

static inline int etcd_kv_to_node(struct etcd_kv *kv,
				  struct etcd_node *node)
{
	char *attr;
	unsigned long num;
#ifdef HAVE_DISKVNODES
	struct disk_info *disk_info = NULL;
	char *disk;
	int ret, disk_num = -1;
#endif

	attr = strrchr(kv->key, '/');
	if (!attr) {
		sd_debug("skipping key '%s'", kv->key);
		return -EINVAL;
	}
	attr++;
	if (!strcmp(attr, "addr")) {
		str_to_node(kv->value, &node->node);
		return 0;
	}
	if (!strcmp(attr, "io_addr")) {
		str_to_io_node(kv->value, &node->node);
		return 0;
	}
	if (!strcmp(attr, "type")) {
		node->node.nid.type = transport_str_to_type(kv->value);
		return 0;
	}
	if (!strcmp(attr, "io_type")) {
		node->node.nid.io_type = transport_str_to_type(kv->value);
		return 0;
	}
	if (!strcmp(attr, "status")) {
		node->status = etcd_status_from_string(kv->value);
		return 0;
	}
	errno = 0;
	num = strtoul(kv->value, NULL, 10);
	if (errno) {
		sd_debug("parsing error on '%s'", kv->value);
		return -errno;
	}
	if (!strcmp(attr, "zone"))
		node->node.zone = num;
	else if (!strcmp(attr, "nr_vnodes"))
		node->node.nr_vnodes = num;
	else if (!strcmp(attr, "space"))
		node->node.space = num;
#ifdef HAVE_DISKVNODES
	else if ((disk = strstr(kv->key, "disks"))) {
		ret = sscanf(disk, "disks/%u/%s", &disk_num, attr);
		if (ret != 2) {
			sd_debug("cannot parse '%s'", disk);
			return -EINVAL;
		}
		if (disk_num >= DISK_MAX)
			return -EINVAL;
		disk_info = &node->node.disks[disk_num];
		if (!strcmp(attr, "disk_id"))
			disk_info->disk_id = num;
		else if (!strcmp(attr, "disk_space"))
			disk_info->disk_space = num;
		else {
			sd_debug("unhandled disk addribute '%s'", attr);
			return -EINVAL;
		}
	}
#endif
	else {
		sd_debug("unhandled attribute '%s'", attr);
		return -EINVAL;
	}
	return 0;
}

static inline int etcd_node_download(struct etcd_node *node)
{
	char key[1024];
	struct etcd_kv *kvs;
	int i, rc, num_kvs;

	snprintf(key, sizeof(key), DEFAULT_BASE MEMBER_ZNODE "%s/",
		 node->node_id);
	num_kvs = etcd_kv_range(node->ctx, key, &kvs);
	if (num_kvs < 0)
		return num_kvs;
	for (i = 0; i < num_kvs; i++) {
		struct etcd_kv *kv = &kvs[i];

		rc = etcd_kv_to_node(kv, node);
		if (rc < 0)
			return rc;
	}
	etcd_kv_free(kvs, num_kvs);
	return num_kvs;
}

static int etcd_wait_for_node(struct etcd_ctx *ctx)
{
	enum etcd_status_type cur_status;
	char cur_val[16], *key;
	int rc, tmo = this_ctx->ttl;

	rc = asprintf(&key, DEFAULT_BASE MEMBER_ZNODE "%s/status",
		       this_node.node_id);
	if (rc < 0)
		return -ENOMEM;
retry:
	rc = etcd_kv_get(ctx, key, cur_val, sizeof(cur_val));
	if (rc < 0) {
		rc = 0;
		goto out;
	}
	cur_status = etcd_status_from_string(cur_val);
	if (cur_status == STATUS_LEAVE) {
		sd_info("node %s in status '%s', removing",
			this_node.node_id, cur_val);
		etcd_node_delete(&this_node);
		rc = 0;
		goto out;
	}
	rc = -EBUSY;
	if (tmo-- > 0) {
		sd_warn("node %s in status '%s', retrying",
			this_node.node_id, cur_val);
		sleep(1);
		goto retry;
	}
out:
	free(key);
	return rc;
}

static int etcd_node_status(struct etcd_ctx *ctx, enum etcd_status_type status)
{
	const char *old_val, *new_val;
	char cur_val[16], *key;
	int rc;

	new_val = etcd_status_names[status];

	rc = asprintf(&key, DEFAULT_BASE MEMBER_ZNODE "%s/status",
		       this_node.node_id);
	if (rc < 0)
		return -ENOMEM;
	if (status == STATUS_LEAVE) {
		rc = etcd_kv_delete(ctx, key);
		this_node.status = status;
		goto out;
	}
retry:
	old_val = etcd_status_names[this_node.status];
	memset(cur_val, 0, sizeof(cur_val));
	rc = etcd_kv_txn_update(ctx, key, old_val, new_val,
				cur_val, sizeof(cur_val));
	if (rc < 0) {
		sd_debug("failed to update node status from '%s' to '%s', error %d",
			 old_val, new_val, rc);
		free(key);
		return rc;
	} else if (strlen(cur_val)) {
		enum etcd_status_type cur_status;

		/*
		 * etcd_kv_txn_update() returns the new value on success,
		 * and the current value if the comparison failed.  Either
		 * way, if the key now holds the requested status we are
		 * done; the master might have set it for us already.
		 */
		cur_status = etcd_status_from_string(cur_val);
		if (cur_status == status) {
			sd_debug("update status from '%s' to '%s'",
				 old_val, new_val);
			this_node.status = status;
			goto out;
		}
		sd_debug("node status from '%s' to '%s' rejected, is '%s'",
			 old_val, new_val, cur_val);
		this_node.status = cur_status;
		goto retry;
	} else {
		sd_debug("update status from '%s' to '%s'",
			 old_val, new_val);
		this_node.status = status;
	}
out:
	free(key);
	return rc;
}

/*
 * Atomically move a joining node from 'join' to 'accept' on behalf of the
 * master.  A join request may be re-sent (see etcd_join_retry()), and the
 * master may change in between, so this is what guarantees that a node is
 * accepted exactly once.  Returns 0 if we accepted the node, -EALREADY if
 * the node is not in 'join' state (anymore), or a negative error.
 */
static int etcd_node_accept(struct etcd_ctx *ctx, const char *node_id)
{
	char *key;
	int rc;

	rc = asprintf(&key, DEFAULT_BASE MEMBER_ZNODE "%s/status", node_id);
	if (rc < 0)
		return -ENOMEM;
	/*
	 * Don't ask for the current value: it would be returned both on
	 * success and when the node had already been accepted, and we
	 * need to tell these apart.  Without it a failed comparison is
	 * reported as -EKEYREJECTED, and a missing key as -EPERM.
	 */
	rc = etcd_kv_txn_update(ctx, key, etcd_status_names[STATUS_JOIN],
				etcd_status_names[STATUS_ACCEPT], NULL, 0);
	free(key);
	switch (rc) {
	case 0:
		return 0;
	case -EKEYREJECTED:
		sd_debug("node '%s' not in status 'join', not accepting",
			 node_id);
		return -EALREADY;
	case -EPERM:
		/* The status key is gone, and so is the node */
		sd_debug("node '%s' not registered, not accepting", node_id);
		return -EALREADY;
	default:
		sd_err("failed to accept node '%s', error %d", node_id, rc);
		return rc;
	}
}

static int etcd_update_status(struct etcd_ctx *ctx, enum sd_status status)
{
	const char *old_val, *new_val;
	char cur_val[16], key[256];
	int rc;

	if (etcd_cinfo.status == status)
		return 0;

	old_val = sd_status_to_string(etcd_cinfo.status);
	if (!old_val)
		goto invalid;

	strcpy(key, DEFAULT_BASE CLUSTER_ZNODE "status");
	new_val = sd_status_to_string(status);
	if (!new_val)
		goto invalid;
retry:
	memset(cur_val, 0, sizeof(cur_val));
	rc = etcd_kv_txn_update(ctx, key, old_val, new_val,
				cur_val, sizeof(cur_val));
	if (rc < 0) {
		sd_debug("failed to update status from '%s' to '%s', error %d",
			 old_val, new_val, rc);
		return rc;
	} else if (strlen(cur_val)) {
		enum sd_status cur_status;

		cur_status = sd_string_to_status(cur_val);
		if (cur_status == status)
			return 0;
		sd_debug("status from '%s' to '%s' rejected, is '%s'",
			 old_val, new_val, cur_val);
		old_val = sd_status_to_string(cur_status);
		switch (cur_status) {
		case SD_STATUS_INVALID:
			goto invalid;
		case SD_STATUS_WAIT:
			cur_status = SD_STATUS_OK;
			break;
		case SD_STATUS_OK:
			cur_status = SD_STATUS_SHUTDOWN;
			break;
		default:
			etcd_cinfo.status = cur_status;
			return 0;
		}
		new_val = sd_status_to_string(cur_status);
		goto retry;
	} else
		sd_debug("update status from '%s' to '%s'",
			 old_val, new_val);
	return rc;
invalid:
	sd_debug("invalid status update from '%d' to '%d'",
		 etcd_cinfo.status, status);
	return -EINVAL;
}

#define UPDATE_CINFO_FROM_ETCD(c, a, k, v)	\
	else if (!strcmp(k, #a)) (c)->a = v

static int etcd_cinfo_download(struct etcd_ctx *ctx,
			       struct etcd_cluster_info *cinfo)
{
	int num_kvs, i;
	char key[1024];
	struct etcd_kv *kvs;

	strcpy(key, DEFAULT_BASE CLUSTER_ZNODE);
	num_kvs = etcd_kv_range(ctx, key, &kvs);
	if (num_kvs < 0)
		return num_kvs;
	sd_assert(kvs != NULL);
	for (i = 0; i < num_kvs; i++) {
		const char *attr;
		unsigned long val;

		attr = strrchr(kvs[i].key, '/');
		if (!attr) {
			sd_warn("invalid key '%s'", kvs[i].key);
			continue;
		}
		attr++;
		/* Skip event mailbox */
		if (!strcmp(attr, EV_ZNODE))
			continue;
		if (!strcmp(attr, "default_store")) {
			if (kvs[i].value_len)
				strcpy((char *)cinfo->default_store,
				       kvs[i].value);
			continue;
		}
		if (!strcmp(attr, "status")) {
			enum sd_status status;
			status = sd_string_to_status(kvs[i].value);
			if (status)
				cinfo->status = status;
			continue;
		}
		val = strtoul(kvs[i].value, NULL, 10);

		if (!strcmp(attr, "proto_ver"))
			cinfo->proto_ver = val;
		UPDATE_CINFO_FROM_ETCD(cinfo, disable_recovery,
				       attr, val);
		UPDATE_CINFO_FROM_ETCD(cinfo, nr_nodes, attr, val);
		UPDATE_CINFO_FROM_ETCD(cinfo, epoch, attr, val);
		UPDATE_CINFO_FROM_ETCD(cinfo, ctime, attr, val);
		UPDATE_CINFO_FROM_ETCD(cinfo, flags, attr, val);
		UPDATE_CINFO_FROM_ETCD(cinfo, nr_copies, attr, val);
		UPDATE_CINFO_FROM_ETCD(cinfo, copy_policy, attr, val);
		UPDATE_CINFO_FROM_ETCD(cinfo, block_size_shift,
				       attr, val);
		else
			sd_debug("unhandled attribute '%s'", attr);
	}
	etcd_kv_free(kvs, num_kvs);
	return num_kvs;
}

static int etcd_cinfo_init(struct etcd_ctx *ctx)
{
	char key[1024];
	const char *attr;
	int rc = 0;
	const char *v;

	attr = "status";
	sprintf(key, DEFAULT_BASE CLUSTER_ZNODE "%s", attr);
	v = sd_status_to_string(etcd_cinfo.status);
	if (!v)
		return -EINVAL;
	rc = etcd_kv_store(ctx, key, v, strlen(v));
	if (rc < 0)
		return rc;
	sd_debug("initializing status to '%s'", v);
	return rc;
}

static void etcd_set_from_cinfo(struct cluster_info *cinfo)
{
	etcd_cinfo.ctime = cinfo->ctime;
	etcd_cinfo.proto_ver = cinfo->proto_ver;
	etcd_cinfo.disable_recovery = cinfo->disable_recovery;
	etcd_cinfo.nr_nodes = cinfo->nr_nodes;
	etcd_cinfo.epoch = cinfo->epoch;
	etcd_cinfo.flags = cinfo->flags;
	etcd_cinfo.nr_copies = cinfo->nr_copies;
	etcd_cinfo.copy_policy = cinfo->copy_policy;
	etcd_cinfo.block_size_shift = cinfo->block_size_shift;
	strcpy((char *)etcd_cinfo.default_store,
	       (char *)cinfo->default_store);
}

#define SET_ETCD_FROM_CINFO(e, c, a)		\
	if ((e)->a != (c)->a) { \
		char val[256]; \
		sprintf(key, DEFAULT_BASE CLUSTER_ZNODE "%s", #a); \
		sprintf(val, "%u", (c)->a);		   \
		rc = etcd_kv_store(ctx, key, val, strlen(val)); \
		if (rc < 0) return rc; \
	}

static int etcd_update_from_cinfo(struct etcd_ctx *ctx,
				  struct cluster_info *cinfo)
{
	char key[1024];
	const char *attr;
	int rc = 0;

	if (strcmp((char *)etcd_cinfo.default_store,
		   (char *)cinfo->default_store)) {
		const char *val = (char *)cinfo->default_store;
		attr = "default_store";
		sprintf(key, DEFAULT_BASE CLUSTER_ZNODE "%s", attr);
		rc = etcd_kv_store(ctx, key, val, strlen(val));
		if (rc < 0)
			return rc;
	}
	if (etcd_cinfo.status != cinfo->status) {
		rc = etcd_update_status(ctx, cinfo->status);
		if (rc < 0)
			return rc;
	}
	if (etcd_cinfo.ctime < cinfo->ctime) {
		char val[256];

		strcpy(key, DEFAULT_BASE CLUSTER_ZNODE "ctime");
		sprintf(val, "%" PRIu64, cinfo->ctime);
		rc = etcd_kv_store(ctx, key, val, strlen(val));
		if (rc < 0) return rc;
	}
	if (etcd_cinfo.epoch < cinfo->epoch)
	SET_ETCD_FROM_CINFO(&etcd_cinfo, cinfo, proto_ver);
	SET_ETCD_FROM_CINFO(&etcd_cinfo, cinfo, disable_recovery);
	SET_ETCD_FROM_CINFO(&etcd_cinfo, cinfo, nr_nodes);
	SET_ETCD_FROM_CINFO(&etcd_cinfo, cinfo, epoch);
	SET_ETCD_FROM_CINFO(&etcd_cinfo, cinfo, flags);
	SET_ETCD_FROM_CINFO(&etcd_cinfo, cinfo, nr_copies);
	SET_ETCD_FROM_CINFO(&etcd_cinfo, cinfo, copy_policy);
	SET_ETCD_FROM_CINFO(&etcd_cinfo, cinfo, block_size_shift);
	return rc;
}


static void etcd_status_to_json(struct json_object *obj, enum sd_status status)
{
	const char *status_str = sd_status_to_string(status);

	if (!status_str)
		return;

	json_object_object_add(obj, "status",
			       json_object_new_string(status_str));
}

#define UPDATE_JSON_INT(o, c, n) \
	if ((c)->n)					\
		json_object_object_add(o, #n,		\
			json_object_new_int((c)->n))

static void etcd_cinfo_to_json(struct cluster_info *cinfo,
			       struct json_object *obj,
			       struct etcd_node *node)
{
	const char *default_store = (const char *)cinfo->default_store;
	struct json_object *cinfo_obj;

	cinfo_obj = json_object_new_object();
	UPDATE_JSON_INT(cinfo_obj, cinfo, proto_ver);
	if (cinfo->disable_recovery)
		json_object_object_add(cinfo_obj, "disable_recovery",
			json_object_new_boolean(cinfo->disable_recovery));
	UPDATE_JSON_INT(cinfo_obj, cinfo, nr_nodes);
	UPDATE_JSON_INT(cinfo_obj, cinfo, epoch);
	if (cinfo->ctime)
		json_object_object_add(cinfo_obj, "ctime",
			json_object_new_uint64(cinfo->ctime));
	UPDATE_JSON_INT(cinfo_obj, cinfo, flags);
	UPDATE_JSON_INT(cinfo_obj, cinfo, nr_copies);
	UPDATE_JSON_INT(cinfo_obj, cinfo, copy_policy);
	UPDATE_JSON_INT(cinfo_obj, cinfo, block_size_shift);
	etcd_status_to_json(cinfo_obj, cinfo->status);
	if (strlen(default_store))
		json_object_object_add(cinfo_obj, "default_store",
				       json_object_new_string(default_store));

	nodes_to_json(cinfo->nodes, cinfo->nr_nodes, cinfo_obj);

	json_object_object_add(obj, "cluster", cinfo_obj);
	if (node)
		json_object_object_add(obj, "node",
				       json_object_new_string(node->node_id));
}

static int etcd_json_to_cinfo(struct json_object *obj,
			      struct cluster_info *cinfo,
			      struct etcd_node *node)
{
	struct json_object_iterator itb, ite;
	struct json_object *cinfo_obj, *node_obj;
	int num_val = 0;

	cinfo_obj = json_object_object_get(obj, "cluster");
	if (!cinfo_obj) {
		sd_warn("invalid json payload, 'cluster' missing");
		return 0;
	}
	itb = json_object_iter_begin(cinfo_obj);
	ite = json_object_iter_end(cinfo_obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);

		if (!strcmp(key, "proto_ver"))
			cinfo->proto_ver = json_object_get_int(val_obj);
		else if (!strcmp(key, "disable_recovery"))
			cinfo->disable_recovery =
				json_object_get_boolean(val_obj);
		else if (!strcmp(key, "nr_nodes"))
			cinfo->nr_nodes = json_object_get_int(val_obj);
		else if (!strcmp(key, "epoch"))
			cinfo->epoch = json_object_get_int(val_obj);
		else if (!strcmp(key, "ctime"))
			cinfo->ctime = json_object_get_uint64(val_obj);
		else if (!strcmp(key, "flags"))
			cinfo->flags = json_object_get_int(val_obj);
		else if (!strcmp(key, "nr_copies"))
			cinfo->nr_copies = json_object_get_int(val_obj);
		else if (!strcmp(key, "copy_policy"))
			cinfo->copy_policy = json_object_get_int(val_obj);
		else if (!strcmp(key, "block_size_shift"))
			cinfo->block_size_shift = json_object_get_int(val_obj);
		else if (!strcmp(key, "status")) {
			const char *status = json_object_get_string(val_obj);

			cinfo->status = sd_string_to_status(status);
		} else if (!strcmp(key, "default_store")) {
			strcpy((char *)cinfo->default_store,
			       json_object_get_string(val_obj));
		} else if (!strcmp(key, "nodes")) {
			int nr_nodes;
			json_to_nodes(val_obj, cinfo->nodes, &nr_nodes);
			cinfo->nr_nodes = nr_nodes;
		} else {
			sd_warn("unhandled key '%s'", key);
			num_val--;
		}
		num_val++;
		json_object_iter_next(&itb);
	}
	sd_debug("cinfo proto_ver %d, flags %d, status %d",
		 cinfo->proto_ver, cinfo->flags, cinfo->status);
	node_obj = json_object_object_get(obj, "node");
	if (node && node_obj) {
		int ret;

		strcpy(node->node_id, json_object_get_string(node_obj));
		ret = etcd_node_download(node);
		if (ret < 0) {
			sd_warn("failed to download '%s'", node->node_id);
			return 0;
		}
		sd_debug("node %s id %s",
			 node->node_id, node_to_str(&node->node));
	}
	return num_val;
}

/*
 * Read the members registered in etcd as of revision 'rev' (0 for the
 * current ones) into 'root', adding the ones which aren't in there yet.
 * The order of a node is the create revision of its 'addr' key.  Nodes
 * without an address are dropped.
 */
static int etcd_load_members(struct etcd_ctx *ctx, int64_t rev,
			     struct rb_root *root)
{
	static const uint8_t empty_addr[16];
	char base[MAX_NODE_STR_LEN];
	struct etcd_node *node;
	struct etcd_kv *kvs;
	int num_kvs, i, rc;

	strcpy(base, DEFAULT_BASE MEMBER_ZNODE);
	num_kvs = etcd_kv_range_rev(ctx, base, rev, &kvs);
	if (num_kvs < 0)
		return num_kvs;
	for (i = 0; i < num_kvs; i++) {
		struct etcd_kv *kv = &kvs[i];
		struct etcd_node node_key;
		char *key, *a;

		key = kv->key + strlen(base);
		strcpy(node_key.node_id, key);
		a = strchr(node_key.node_id, '/');
		*a = '\0';
		node = rb_search(root, &node_key, rb, etcd_node_cmp);
		if (!node) {
			node = xzalloc(sizeof(*node));
			node->ctx = ctx;
			strcpy(node->node_id, node_key.node_id);
			if (rb_insert(root, node, rb, etcd_node_cmp)) {
				sd_err("etcd node '%s' hash collision",
				       node->node_id);
			}
		}
		if (!strcmp(a + 1, "addr"))
			node->order = kv->create_revision;
		rc = etcd_kv_to_node(kv, node);
		if (rc < 0) {
			sd_err("failed to load node attr '%s'", key);
			etcd_kv_free(kvs, num_kvs);
			return rc;
		}
	}
	etcd_kv_free(kvs, num_kvs);

	rb_for_each_entry(node, root, rb) {
		/*
		 * When the lease of a node expires all of its attributes
		 * are dropped and only 'status' is left behind, as that
		 * one is not attached to the lease.  Drop those entries;
		 * they carry no address, so they would collide with each
		 * other in the node tree and silently displace valid
		 * nodes.
		 */
		if (!memcmp(node->node.nid.addr, empty_addr,
			    sizeof(empty_addr))) {
			sd_warn("etcd node '%s' has no address, dropping",
				node->node_id);
			rb_erase(&node->rb, root);
			free(node);
		}
	}
	return 0;
}

static int etcd_build_node_list(struct etcd_ctx *ctx, struct rb_root *root)
{
	size_t nr_nodes = 0;
	struct etcd_node *node = NULL;
	struct etcd_node *master = NULL, *fallback = NULL;
	int rc;

	/*
	 * The order is recalculated from etcd on every call; nodes which
	 * are no longer registered in etcd keep order 0 and are not
	 * eligible for master or fallback.  Using an order which is local
	 * to this sheep (eg the order in which we first saw the nodes) is
	 * not an option: sheep which saw a different history would elect
	 * different masters, and each would wait for the other one to
	 * accept the joining nodes.
	 */
	rb_for_each_entry(node, root, rb)
		node->order = 0;

	rc = etcd_load_members(ctx, 0, root);
	if (rc < 0)
		return rc;
	rb_for_each_entry(node, root, rb) {
		if (!node->order)
			continue;
		if (!master || node->order < master->order) {
			fallback = master;
			master = node;
		} else if (!fallback || node->order < fallback->order)
			fallback = node;
	}
	rb_for_each_entry(node, root, rb) {
		node->is_master = (node == master);
		node->is_fallback = (node == fallback);
		sd_debug("etcd node rev %" PRId64 " '%s', status '%s'%s%s",
			 node->order, node->node_id,
			 etcd_status_names[node->status],
			 node->is_master ? " master" : "",
			 node->is_fallback ? " fallback" : "");
		nr_nodes++;
	}
	sd_debug("%zu nodes", nr_nodes);
	return nr_nodes;
}

static struct etcd_node *etcd_get_node_from_list(const char *node_id)
{
	struct etcd_node *node, lookup;

	strcpy(lookup.node_id, node_id);
	rb_init_node(&lookup.rb);
	sd_mutex_lock(&etcd_node_mutex);
	node = rb_search(&etcd_node_root, &lookup,
			 rb, etcd_node_cmp);
	sd_mutex_unlock(&etcd_node_mutex);
	return node;
}

static inline int etcd_node_is_master(struct etcd_ctx *ctx,
				      struct rb_root *root,
				      struct etcd_node *node)
{
	struct etcd_node *master = NULL, *fallback = NULL, *tmp;
	int num_nodes = 0;
	bool is_master = false;

	rb_for_each_entry(tmp, root, rb) {
		if (tmp->is_master)
			master = tmp;
		else if (tmp->is_fallback)
			fallback = tmp;
		sd_debug("rev %" PRId64 " '%s' status %s master '%s' fallback '%s'",
			 tmp->order, tmp->node_id,
			 etcd_status_names[tmp->status],
			 master ? master->node_id : "<none>",
			 fallback ? fallback->node_id : "<none>");
		num_nodes++;
	}
	if (!num_nodes)
		is_master = true;
	else if (master) {
		/*
		 * The master cannot accept itself if there are other nodes
		 * (see sd_join_handler()), so requests for the master are
		 * handled by the fallback.
		 */
		if (!etcd_node_cmp(master, node) && fallback)
			is_master = !etcd_node_cmp(fallback, &this_node);
		else
			is_master = !etcd_node_cmp(master, &this_node);
	}
	return is_master;
}

static int etcd_update_event(struct etcd_ctx *ctx, enum etcd_event_type type,
			     struct json_object *obj)
{
	char key[1024] = {};
	const char *event, *json_str;
	int rc;

	event = etcd_event_names[type];
	if (!event) {
		sd_warn("invalid type %d", type);
		return SD_RES_CLUSTER_ERROR;
	}
	json_object_object_add(obj, "event",
			       json_object_new_string(event));
	json_str = json_object_to_json_string_ext(obj,
						  JSON_C_TO_STRING_PLAIN);
	strcpy(key, DEFAULT_BASE CLUSTER_ZNODE EV_ZNODE);

	rc = etcd_kv_store(ctx, key, json_str, strlen(json_str));
	if (rc < 0) {
		sd_err("failed, event %s (%d), %d", event, type, rc);
		return SD_RES_CLUSTER_ERROR;
	}
	return SD_RES_SUCCESS;
}

static void block_event_list_del(struct etcd_node *n)
{
	struct etcd_block_node *blocked_node, *tmp;

	sd_mutex_lock(&etcd_block_mutex);
	list_for_each_entry_safe(blocked_node, tmp, &etcd_block_list, list) {
		if (strcmp(blocked_node->node_id, n->node_id))
			continue;
		list_del(&blocked_node->list);
		free(blocked_node);
	}
	sd_mutex_unlock(&etcd_block_mutex);
}

static void etcd_vdi_to_json(struct sd_req *req, struct json_object *obj)
{
	json_object_object_add(obj, "vdi_size",
		json_object_new_uint64(req->vdi.vdi_size));
	UPDATE_JSON_INT(obj, &req->vdi, base_vdi_id);
	UPDATE_JSON_INT(obj, &req->vdi, copies);
	UPDATE_JSON_INT(obj, &req->vdi, copy_policy);
	UPDATE_JSON_INT(obj, &req->vdi, store_policy);
	UPDATE_JSON_INT(obj, &req->vdi, block_size_shift);
	UPDATE_JSON_INT(obj, &req->vdi, snapid);
	UPDATE_JSON_INT(obj, &req->vdi, acl);
	UPDATE_JSON_INT(obj, &req->vdi, vdi_flags);
}

static void etcd_vdi_lock_to_json(struct sd_req *req, struct json_object *obj)
{
	UPDATE_JSON_INT(obj, &req->vdi_lock, vid);
	UPDATE_JSON_INT(obj, &req->vdi_lock, snapid);
	UPDATE_JSON_INT(obj, &req->vdi_lock, index);
	UPDATE_JSON_INT(obj, &req->vdi_lock, acl);
}

static void etcd_cluster_to_json(struct sd_req *req, struct json_object *obj)
{
	json_object_object_add(obj, "oid",
		json_object_new_uint64(req->cluster.oid));
	json_object_object_add(obj, "ctime",
		json_object_new_uint64(req->cluster.ctime));
	UPDATE_JSON_INT(obj, &req->cluster, copies);
	UPDATE_JSON_INT(obj, &req->cluster, copy_policy);
	UPDATE_JSON_INT(obj, &req->cluster, flags);
	UPDATE_JSON_INT(obj, &req->cluster, tag);
	UPDATE_JSON_INT(obj, &req->cluster, nodes_nr);
	UPDATE_JSON_INT(obj, &req->cluster, block_size_shift);
}

static void etcd_obj_to_json(struct sd_req *req, struct json_object *obj)
{
	json_object_object_add(obj, "oid",
		json_object_new_uint64(req->obj.oid));
	json_object_object_add(obj, "cow_oid",
		json_object_new_uint64(req->obj.cow_oid));
	UPDATE_JSON_INT(obj, &req->obj, copies);
	UPDATE_JSON_INT(obj, &req->obj, copy_policy);
	UPDATE_JSON_INT(obj, &req->obj, ec_index);
	UPDATE_JSON_INT(obj, &req->obj, tgt_epoch);
	UPDATE_JSON_INT(obj, &req->obj, offset);
}

static void etcd_vdi_state_to_json(struct sd_req *req, struct json_object *obj)
{
	UPDATE_JSON_INT(obj, &req->vdi_state, old_vid);
	UPDATE_JSON_INT(obj, &req->vdi_state, new_vid);
	UPDATE_JSON_INT(obj, &req->vdi_state, copies);
	UPDATE_JSON_INT(obj, &req->vdi_state, acl);
	if (req->vdi_state.set_bitmap)
		json_object_object_add(obj, "set_bitmap",
				       json_object_new_boolean(true));
	if (req->vdi_state.set_deleted)
		json_object_object_add(obj, "set_deleted",
				       json_object_new_boolean(true));
	UPDATE_JSON_INT(obj, &req->vdi_state, copy_policy);
	UPDATE_JSON_INT(obj, &req->vdi_state, block_size_shift);
	UPDATE_JSON_INT(obj, &req->vdi_state, old_acl);
}

static int etcd_msg_to_json(struct vdi_op_message *msg,
			     struct json_object *obj,
			     void *data, size_t data_len)
{
	struct sd_req *req = &msg->req;
	struct sd_rsp *rsp = &msg->rsp;
	struct json_object *req_obj, *rsp_obj;
	struct json_object *vdi_obj, *data_obj, *node_obj, *lock_obj;
	struct sheepdog_vdi_attr *vdi_attr;
	struct sd_node *node;

	req_obj = json_object_new_object();
	UPDATE_JSON_INT(req_obj, req, proto_ver);
	UPDATE_JSON_INT(req_obj, req, opcode);
	UPDATE_JSON_INT(req_obj, req, flags);
	UPDATE_JSON_INT(req_obj, req, epoch);
	UPDATE_JSON_INT(req_obj, req, id);
	UPDATE_JSON_INT(req_obj, req, data_length);
	switch (req->opcode) {
	case SD_OP_NEW_VDI:
		vdi_obj = json_object_new_object();
		etcd_vdi_to_json(&msg->req, vdi_obj);
		json_object_object_add(req_obj, "vdi", vdi_obj);
		if (data_len) {
			data_obj = json_object_new_object();
			json_object_object_add(data_obj, "vdi_name",
					       json_object_new_string(data));
			json_object_object_add(obj, "data", data_obj);
		}
		break;
	case SD_OP_RELEASE_VDI:
		vdi_obj = json_object_new_object();
		etcd_vdi_to_json(&msg->req, vdi_obj);
		json_object_object_add(req_obj, "vdi", vdi_obj);
		break;
	case SD_OP_GET_VDI_INFO:
	case SD_OP_DEL_VDI:
	case SD_OP_LOCK_VDI:
		vdi_obj = json_object_new_object();
		etcd_vdi_to_json(&msg->req, vdi_obj);
		json_object_object_add(req_obj, "vdi", vdi_obj);
		if (data_len) {
			data_obj = json_object_new_object();
			json_object_object_add(data_obj, "vdi_name",
					       json_object_new_string(data));
			json_object_object_add(obj, "data", data_obj);
		}
		break;
	case SD_OP_REGISTER_VDI:
	case SD_OP_UNREGISTER_VDI:
	case SD_OP_GET_VDI_LOCK_STATE:
		lock_obj = json_object_new_object();
		etcd_vdi_lock_to_json(&msg->req, lock_obj);
		json_object_object_add(req_obj, "vdi_lock", lock_obj);
		if (data_len == sizeof(struct node_id)) {
			/*
			 * nvmet registers with its NVMe port, see
			 * vdi_lock_get_participant(); it is binary, not
			 * an owner string.
			 */
			const struct node_id *nid = data;

			data_obj = json_object_new_object();
			json_object_object_add(data_obj, "io_nid",
				json_object_new_string(node_id_to_str(nid,
								      true)));
			json_object_object_add(data_obj, "io_flags",
				json_object_new_int(nid->io_flags));
			json_object_object_add(obj, "data", data_obj);
		} else if (data_len) {
			data_obj = json_object_new_object();
			json_object_object_add(data_obj, "owner",
					       json_object_new_string(data));
			json_object_object_add(obj, "data", data_obj);
		}
		break;
	case SD_OP_MAKE_FS:
		vdi_obj = json_object_new_object();
		etcd_cluster_to_json(&msg->req, vdi_obj);
		json_object_object_add(req_obj, "cluster", vdi_obj);
		if (data_len) {
			data_obj = json_object_new_object();
			json_object_object_add(data_obj, "store_name",
					       json_object_new_string(data));
			json_object_object_add(obj, "data", data_obj);
		}
		break;
	case SD_OP_GET_VDI_ATTR:
		if (data_len) {
			vdi_attr = (struct sheepdog_vdi_attr *)data;
			vdi_obj = json_object_new_object();
			etcd_vdi_to_json(&msg->req, vdi_obj);
			json_object_object_add(req_obj, "vdi", vdi_obj);
			vdi_obj = json_object_new_object();
			json_object_object_add(vdi_obj, "name",
					       json_object_new_string(vdi_attr->name));
			json_object_object_add(vdi_obj, "tag",
					       json_object_new_string(vdi_attr->tag));
			UPDATE_JSON_INT(vdi_obj, vdi_attr, snap_id);
			json_object_object_add(vdi_obj, "key",
					       json_object_new_string(vdi_attr->key));
			data_obj = json_object_new_object();
			json_object_object_add(data_obj, "vdi_attr", vdi_obj);
			json_object_object_add(obj, "data", data_obj);
		}
		break;
	case SD_OP_NOTIFY_VDI_DEL:
	case SD_OP_NOTIFY_NS_CHANGE:
		if (data_len) {
			uint32_t *vdi_id = (uint32_t *)data;
			data_obj = json_object_new_object();
			json_object_object_add(data_obj, "vdi_id",
					       json_object_new_int(*vdi_id));
			json_object_object_add(obj, "data", data_obj);
		}
		break;
	case SD_OP_DELETE_CACHE:
	case SD_OP_ALTER_CLUSTER_COPY:
		vdi_obj = json_object_new_object();
		etcd_cluster_to_json(&msg->req, vdi_obj);
		json_object_object_add(req_obj, "cluster", vdi_obj);
		break;
	case SD_OP_COMPLETE_RECOVERY:
		vdi_obj = json_object_new_object();
		etcd_obj_to_json(&msg->req, vdi_obj);
		json_object_object_add(req_obj, "obj", vdi_obj);
		if (data_len) {
			node = (struct sd_node *)data;
			data_obj = json_object_new_object();
			node_obj = json_object_new_object();
			node_to_json(node, node_obj);
			json_object_object_add(data_obj, "node", node_obj);
			json_object_object_add(obj, "data", data_obj);
		}
		break;
	case SD_OP_NOTIFY_VDI_ADD:
	case SD_OP_ALTER_VDI_COPY:
	case SD_OP_ALTER_VDI_ACL:
		vdi_obj = json_object_new_object();
		etcd_vdi_state_to_json(&msg->req, vdi_obj);
		json_object_object_add(req_obj, "vdi_state", vdi_obj);
		break;
	case SD_OP_INODE_COHERENCE:
		vdi_obj = json_object_new_object();
		UPDATE_JSON_INT(vdi_obj, &req->inode_coherence, vid);
		if (req->inode_coherence.validate)
			json_object_object_add(vdi_obj, "validate",
					       json_object_new_boolean(true));
		json_object_object_add(req_obj, "inode_coherence",
				       vdi_obj);
		break;
	case SD_OP_VDI_ACL_BUSY:
		vdi_obj = json_object_new_object();
		json_object_object_add(vdi_obj, "vid",
			json_object_new_int(req->acl_busy.vid));
		json_object_object_add(vdi_obj, "set",
			json_object_new_boolean(!!req->acl_busy.set));
		/* the cookie is opaque, so a negative int64 is fine */
		json_object_object_add(vdi_obj, "cookie",
			json_object_new_int64((int64_t)req->acl_busy.cookie));
		json_object_object_add(req_obj, "acl_busy", vdi_obj);
		break;
	case SD_OP_VDI_RESV:
		vdi_obj = json_object_new_object();
		json_object_object_add(vdi_obj, "vid",
			json_object_new_int(req->resv.vid));
		json_object_object_add(vdi_obj, "op",
			json_object_new_int(req->resv.op));
		json_object_object_add(vdi_obj, "action",
			json_object_new_int(req->resv.action));
		json_object_object_add(vdi_obj, "rtype",
			json_object_new_int(req->resv.rtype));
		json_object_object_add(vdi_obj, "iekey",
			json_object_new_boolean(!!req->resv.iekey));
		/* the keys are opaque, so a negative int64 is fine */
		json_object_object_add(vdi_obj, "crkey",
			json_object_new_int64((int64_t)req->resv.crkey));
		json_object_object_add(vdi_obj, "nkey",
			json_object_new_int64((int64_t)req->resv.nkey));
		json_object_object_add(vdi_obj, "cptpl",
			json_object_new_int(req->resv.cptpl));
		json_object_object_add(req_obj, "resv", vdi_obj);
		/* the Host Identifier, or the record of SD_RESV_LOAD */
		if (data_len) {
			char *hex = xmalloc(data_len * 2 + 1);

			for (size_t i = 0; i < data_len; i++)
				snprintf(hex + i * 2, 3, "%02x",
					 ((uint8_t *)data)[i]);
			data_obj = json_object_new_object();
			json_object_object_add(data_obj, "resv_data",
					       json_object_new_string(hex));
			json_object_object_add(obj, "data", data_obj);
			free(hex);
		}
		break;
	case SD_OP_SHUTDOWN:
		break;
	case SD_OP_FORCE_RECOVER:
		/*
		 * The node list of the previous epoch is generated in
		 * process_work() and has to be handed over to every node
		 * to allow it to start recovery.
		 */
		if (data_len >= sizeof(struct sd_node)) {
			data_obj = json_object_new_object();
			nodes_to_json((struct sd_node *)data,
				      data_len / sizeof(struct sd_node),
				      data_obj);
			json_object_object_add(obj, "data", data_obj);
		}
		break;
	case SD_OP_REWEIGHT:
		break;
	case SD_OP_ENABLE_RECOVER:
		break;
	case SD_OP_DISABLE_RECOVER:
		break;
	default:
		sd_warn("unhandled opcode %d", req->opcode);
		return SD_RES_INVALID_PARMS;
		break;
	}
	json_object_object_add(obj, "req", req_obj);

	rsp_obj = json_object_new_object();
	UPDATE_JSON_INT(rsp_obj, rsp, proto_ver);
	UPDATE_JSON_INT(rsp_obj, rsp, opcode);
	UPDATE_JSON_INT(rsp_obj, rsp, flags);
	UPDATE_JSON_INT(rsp_obj, rsp, epoch);
	UPDATE_JSON_INT(rsp_obj, rsp, id);
	UPDATE_JSON_INT(rsp_obj, rsp, data_length);
	UPDATE_JSON_INT(rsp_obj, rsp, result);

	switch (req->opcode) {
	case SD_OP_NEW_VDI:
	case SD_OP_DEL_VDI:
	case SD_OP_GET_VDI_INFO:
	case SD_OP_GET_VDI_ATTR:
	case SD_OP_LOCK_VDI:
		vdi_obj = json_object_new_object();
		UPDATE_JSON_INT(vdi_obj, &rsp->vdi, vdi_id);
		UPDATE_JSON_INT(vdi_obj, &rsp->vdi, attr_id);
		UPDATE_JSON_INT(vdi_obj, &rsp->vdi, copies);
		UPDATE_JSON_INT(vdi_obj, &rsp->vdi, block_size_shift);
		UPDATE_JSON_INT(vdi_obj, &rsp->vdi, vdi_flags);
		json_object_object_add(rsp_obj, "vdi", vdi_obj);
		break;
	case SD_OP_REGISTER_VDI:
	case SD_OP_UNREGISTER_VDI:
		vdi_obj = json_object_new_object();
		UPDATE_JSON_INT(vdi_obj, &rsp->vdi_lock, count);
		UPDATE_JSON_INT(vdi_obj, &rsp->vdi_lock, state);
		json_object_object_add(rsp_obj, "vdi_lock", vdi_obj);
		break;
	default:
		break;
	}
	json_object_object_add(obj, "rsp", rsp_obj);

	return SD_RES_SUCCESS;
}

#define DEREF_JSON_INT(o, c, n, k)		\
	else if (!strcmp(k, #n)) (c)->n = json_object_get_int(o)

static void etcd_json_to_req_vdi(struct json_object *obj,
				 struct sd_req *req)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);

		if (!strcmp(key, "vdi_size"))
			req->vdi.vdi_size =
				json_object_get_uint64(val_obj);
		DEREF_JSON_INT(val_obj, &req->vdi, base_vdi_id, key);
		DEREF_JSON_INT(val_obj, &req->vdi, copies, key);
		DEREF_JSON_INT(val_obj, &req->vdi, copy_policy, key);
		DEREF_JSON_INT(val_obj, &req->vdi, store_policy, key);
		DEREF_JSON_INT(val_obj, &req->vdi, block_size_shift, key);
		DEREF_JSON_INT(val_obj, &req->vdi, snapid, key);
		DEREF_JSON_INT(val_obj, &req->vdi, acl, key);
		DEREF_JSON_INT(val_obj, &req->vdi, vdi_flags, key);
		else
			sd_warn("unhandled vdi attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

static void etcd_json_to_rsp_vdi(struct json_object *obj,
				 struct sd_rsp *rsp)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);

		if (!strcmp(key, "vdi_id"))
			rsp->vdi.vdi_id =
				json_object_get_int(val_obj);
		DEREF_JSON_INT(val_obj, &rsp->vdi, attr_id, key);
		DEREF_JSON_INT(val_obj, &rsp->vdi, copies, key);
		DEREF_JSON_INT(val_obj, &rsp->vdi, block_size_shift, key);
		DEREF_JSON_INT(val_obj, &rsp->vdi, vdi_flags, key);
		else
			sd_warn("unhandled vdi attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

static void etcd_json_to_vdi_lock(struct json_object *obj,
				  struct sd_req *req)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);


		if (!strcmp(key, "vid"))
			req->vdi_lock.vid =
				json_object_get_int(val_obj);
		DEREF_JSON_INT(val_obj, &req->vdi_lock, snapid, key);
		DEREF_JSON_INT(val_obj, &req->vdi_lock, index, key);
		DEREF_JSON_INT(val_obj, &req->vdi_lock, acl, key);
		else
			sd_warn("unhandled vdi_lock attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

static void etcd_json_to_cluster(struct json_object *obj,
				 struct sd_req *req)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);

		if (!strcmp(key, "ctime")) {
			req->cluster.ctime =
				json_object_get_uint64(val_obj);
		} else if (!strcmp(key, "oid"))
			req->cluster.oid =
				json_object_get_uint64(val_obj);
		DEREF_JSON_INT(val_obj, &req->cluster, copies, key);
		DEREF_JSON_INT(val_obj, &req->cluster, copy_policy, key);
		DEREF_JSON_INT(val_obj, &req->cluster, flags, key);
		DEREF_JSON_INT(val_obj, &req->cluster, tag, key);
		DEREF_JSON_INT(val_obj, &req->cluster, nodes_nr, key);
		DEREF_JSON_INT(val_obj, &req->cluster, block_size_shift, key);
		else
			sd_warn("unhandled attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

static void etcd_json_to_req_obj(struct json_object *obj,
				 struct sd_req *req)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);

		if (!strcmp(key, "cow_oid")) {
			req->obj.cow_oid =
				json_object_get_uint64(val_obj);
		} else if (!strcmp(key, "oid"))
			req->obj.oid =
				json_object_get_uint64(val_obj);
		DEREF_JSON_INT(val_obj, &req->obj, copies, key);
		DEREF_JSON_INT(val_obj, &req->obj, copy_policy, key);
		DEREF_JSON_INT(val_obj, &req->obj, ec_index, key);
		DEREF_JSON_INT(val_obj, &req->obj, tgt_epoch, key);
		DEREF_JSON_INT(val_obj, &req->obj, offset, key);
		else
			sd_warn("unhandled attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

static void etcd_json_to_rsp_obj(struct json_object *obj,
				 struct sd_rsp *rsp)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);

		if (!strcmp(key, "offset")) {
			rsp->obj.offset =
				json_object_get_uint64(val_obj);
		} else if (!strcmp(key, "copies"))
			rsp->obj.copies =
				json_object_get_int(val_obj);
		else
			sd_warn("unhandled attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

static void etcd_json_to_vdi_state(struct json_object *obj,
				   struct sd_req *req)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);

		if (!strcmp(key, "set_bitmap")) {
			bool set_bitmap = json_object_get_boolean(val_obj);
			req->vdi_state.set_bitmap = set_bitmap;
		} else if (!strcmp(key, "set_deleted")) {
			bool set_deleted = json_object_get_boolean(val_obj);
			req->vdi_state.set_deleted = set_deleted;
		}
		DEREF_JSON_INT(val_obj, &req->vdi_state, old_vid, key);
		DEREF_JSON_INT(val_obj, &req->vdi_state, new_vid, key);
		DEREF_JSON_INT(val_obj, &req->vdi_state, acl, key);
		DEREF_JSON_INT(val_obj, &req->vdi_state, copies, key);
		DEREF_JSON_INT(val_obj, &req->vdi_state, copy_policy, key);
		DEREF_JSON_INT(val_obj, &req->vdi_state, block_size_shift, key);
		DEREF_JSON_INT(val_obj, &req->vdi_state, old_acl, key);
		else
			sd_warn("unhandled attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

static void etcd_json_to_req(struct json_object *obj,
			     struct sd_req *req)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);
		struct json_object *attr_obj;

		if (!strcmp(key, "vdi")) {
			etcd_json_to_req_vdi(val_obj, req);
		} else if (!strcmp(key, "vdi_lock")) {
			etcd_json_to_vdi_lock(val_obj, req);
		} else if (!strcmp(key, "cluster")) {
			etcd_json_to_cluster(val_obj, req);
		} else if (!strcmp(key, "obj")) {
			etcd_json_to_req_obj(val_obj, req);
		} else if (!strcmp(key, "vdi_state")) {
			etcd_json_to_vdi_state(val_obj, req);
		} else if (!strcmp(key, "inode_coherence")) {
			attr_obj = json_object_object_get(val_obj, "vid");
			if (attr_obj)
				req->inode_coherence.vid =
					json_object_get_int(attr_obj);
			attr_obj = json_object_object_get(val_obj,
							  "validate");
			if (attr_obj)
				req->inode_coherence.validate =
					json_object_get_boolean(attr_obj);
		} else if (!strcmp(key, "acl_busy")) {
			attr_obj = json_object_object_get(val_obj, "vid");
			if (attr_obj)
				req->acl_busy.vid =
					json_object_get_int(attr_obj);
			attr_obj = json_object_object_get(val_obj, "set");
			if (attr_obj)
				req->acl_busy.set =
					json_object_get_boolean(attr_obj);
			attr_obj = json_object_object_get(val_obj, "cookie");
			if (attr_obj)
				req->acl_busy.cookie = (uint64_t)
					json_object_get_int64(attr_obj);
		} else if (!strcmp(key, "resv")) {
			attr_obj = json_object_object_get(val_obj, "vid");
			if (attr_obj)
				req->resv.vid = json_object_get_int(attr_obj);
			attr_obj = json_object_object_get(val_obj, "op");
			if (attr_obj)
				req->resv.op = json_object_get_int(attr_obj);
			attr_obj = json_object_object_get(val_obj, "action");
			if (attr_obj)
				req->resv.action =
					json_object_get_int(attr_obj);
			attr_obj = json_object_object_get(val_obj, "rtype");
			if (attr_obj)
				req->resv.rtype = json_object_get_int(attr_obj);
			attr_obj = json_object_object_get(val_obj, "iekey");
			if (attr_obj)
				req->resv.iekey =
					json_object_get_boolean(attr_obj);
			attr_obj = json_object_object_get(val_obj, "crkey");
			if (attr_obj)
				req->resv.crkey = (uint64_t)
					json_object_get_int64(attr_obj);
			attr_obj = json_object_object_get(val_obj, "nkey");
			if (attr_obj)
				req->resv.nkey = (uint64_t)
					json_object_get_int64(attr_obj);
			attr_obj = json_object_object_get(val_obj, "cptpl");
			if (attr_obj)
				req->resv.cptpl = json_object_get_int(attr_obj);
		} else if (!strcmp(key, "proto_ver")) {
			req->proto_ver = json_object_get_int(val_obj);
		} else if (!strcmp(key, "opcode")) {
			req->opcode = json_object_get_int(val_obj);
		} else if (!strcmp(key, "flags")) {
			req->flags = json_object_get_int(val_obj);
		} else if (!strcmp(key, "epoch")) {
			req->epoch = json_object_get_int(val_obj);
		} else if (!strcmp(key, "id")) {
			req->id = json_object_get_int(val_obj);
		} else if (strcmp(key, "data_length"))
			sd_warn("unhandled attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

static void etcd_json_to_rsp_node(struct json_object *obj,
				  struct sd_rsp *rsp)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);

		if (!strcmp(key, "store_size")) {
			rsp->node.store_size =
				json_object_get_uint64(val_obj);
		} else if (!strcmp(key, "store_free"))
			rsp->node.store_free =
				json_object_get_int(val_obj);
		DEREF_JSON_INT(val_obj, &rsp->node, nr_nodes, key);
		else
			sd_warn("unhandled attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

static void etcd_json_to_rsp_vdi_lock(struct json_object *obj,
				      struct sd_rsp *rsp)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);


		if (!strcmp(key, "count"))
			rsp->vdi_lock.count =
				json_object_get_int(val_obj);
		DEREF_JSON_INT(val_obj, &rsp->vdi_lock, state, key);
		else
			sd_warn("unhandled vdi_lock attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

static void etcd_json_to_rsp(struct json_object *obj,
			     struct sd_rsp *rsp)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);

		if (!strcmp(key, "vdi")) {
			etcd_json_to_rsp_vdi(val_obj, rsp);
		} else if (!strcmp(key, "vdi_lock")) {
			etcd_json_to_rsp_vdi_lock(val_obj, rsp);
		} else if (!strcmp(key, "obj")) {
			etcd_json_to_rsp_obj(val_obj, rsp);
		} else if (!strcmp(key, "node")) {
			etcd_json_to_rsp_node(val_obj, rsp);
		} else if (!strcmp(key, "proto_ver")) {
			rsp->proto_ver = json_object_get_int(val_obj);
		} else if (!strcmp(key, "opcode")) {
			rsp->opcode = json_object_get_int(val_obj);
		} else if (!strcmp(key, "flags")) {
			rsp->flags = json_object_get_int(val_obj);
		} else if (!strcmp(key, "epoch")) {
			rsp->epoch = json_object_get_int(val_obj);
		} else if (!strcmp(key, "id")) {
			rsp->id = json_object_get_int(val_obj);
		} else if (!strcmp(key, "data_length")) {
			rsp->data_length = json_object_get_int(val_obj);
		} else if (!strcmp(key, "result")) {
			rsp->result = json_object_get_int(val_obj);
		} else
			sd_warn("unhandled attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

static void etcd_json_to_data(struct etcd_ctx *ctx, struct json_object *obj,
			      void *data, size_t data_length)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);
		struct json_object *attr_obj;

		if (!strcmp(key, "vdi_name") ||
		    !strcmp(key, "store_name") ||
		    !strcmp(key, "owner")) {
			const char *val = json_object_get_string(val_obj);
			size_t data_len = strlen(val);;

			if (data_len > data_length) {
				sd_warn("truncating data to %lu",
					data_length);
				data_len = data_length;
			}
			memcpy(data, val, data_len);
		} else if (!strcmp(key, "lock_owner")) {
			const char *val = json_object_get_string(val_obj);
			struct sd_node node = {};

			/* the owner is always the tail of the data */
			if (data_length < sizeof(node.nid)) {
				sd_warn("invalid lock owner size %lu",
					data_length);
				return;
			}
			if (!str_to_node(val, &node)) {
				sd_warn("failed to parse '%s'", val);
				return;
			}
			memcpy((char *)data + data_length - sizeof(node.nid),
			       &node.nid, sizeof(node.nid));
		} else if (!strcmp(key, "io_nid")) {
			const char *val = json_object_get_string(val_obj);
			struct node_id *nid = data;
			struct sd_node node = {};

			if (data_length != sizeof(*nid)) {
				sd_warn("invalid io_nid size %lu",
					data_length);
				return;
			}
			if (!str_to_io_node(val, &node)) {
				sd_warn("failed to parse '%s'", val);
				return;
			}
			memcpy(nid->io_addr, node.nid.io_addr,
			       sizeof(nid->io_addr));
			nid->io_port = node.nid.io_port;
			nid->io_type = node.nid.io_type;
		} else if (!strcmp(key, "io_flags")) {
			struct node_id *nid = data;

			if (data_length != sizeof(*nid)) {
				sd_warn("invalid io_flags size %lu",
					data_length);
				return;
			}
			nid->io_flags = json_object_get_int(val_obj);
		} else if (!strcmp(key, "vdi_attr")) {
			struct sheepdog_vdi_attr *vdi_attr =
				(struct sheepdog_vdi_attr *)data;
			const char *val;

			if (data_length < sizeof(*vdi_attr)) {
				sd_warn("invalid vdi_attr size %lu",
					data_length);
				return;
			}
			attr_obj = json_object_object_get(val_obj, "name");
			if (attr_obj) {
				val = json_object_get_string(attr_obj);
				strcpy(vdi_attr->name, val);
			}
			attr_obj = json_object_object_get(val_obj, "tag");
			if (attr_obj) {
				val = json_object_get_string(attr_obj);
				strcpy(vdi_attr->tag, val);
			}
			attr_obj = json_object_object_get(val_obj, "snap_id");
			if (attr_obj) {
				vdi_attr->snap_id =
					json_object_get_int(attr_obj);
			}
			attr_obj = json_object_object_get(val_obj, "key");
			if (attr_obj) {
				val = json_object_get_string(attr_obj);
				strcpy(vdi_attr->key, val);
			}
		} else if (!strcmp(key, "resv_data")) {
			const char *val = json_object_get_string(val_obj);
			uint8_t *buf = data;

			if (strlen(val) != data_length * 2) {
				sd_warn("invalid resv_data '%s'", val);
				return;
			}
			for (size_t i = 0; i < data_length; i++)
				sscanf(val + i * 2, "%2hhx", &buf[i]);
		} else if (!strcmp(key, "vdi_id")) {
			uint32_t *id = (uint32_t *)data;

			*id = json_object_get_int(val_obj);
		} else if (!strcmp(key, "node")) {
			struct sd_node *node = (struct sd_node *)data;

			if (data_length < sizeof(*node)) {
				sd_warn("invalde node data size %lu",
					data_length);
				return;
			}
			memset(node, 0, sizeof(*node));
			json_to_node(val_obj, node);
		} else if (!strcmp(key, "nodes")) {
			struct sd_node *nodes = (struct sd_node *)data;
			size_t len = json_object_array_length(val_obj) *
				sizeof(*nodes);
			int nr_nodes = 0;

			if (data_length < len) {
				sd_warn("invalid nodes data size %lu",
					data_length);
				return;
			}
			memset(nodes, 0, len);
			json_to_nodes(val_obj, nodes, &nr_nodes);
		} else
			sd_warn("unhandled attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

static struct vdi_op_message *etcd_json_to_msg(struct json_object *obj,
					       struct etcd_node *node,
					       size_t *msg_len)
{
	struct vdi_op_message *msg;
	struct json_object *req_obj, *rsp_obj, *val_obj;
	struct json_object_iterator itb, ite;
	size_t data_len = 0, req_data_len = 0, rsp_data_len = 0;
	int rsp_result = SD_RES_SUCCESS;

	req_obj = json_object_object_get(obj, "req");
	if (!req_obj) {
		sd_warn("no request element found");
		return NULL;
	}
	val_obj = json_object_object_get(req_obj, "data_length");
	if (val_obj)
		req_data_len = json_object_get_int(val_obj);

	rsp_obj = json_object_object_get(obj, "rsp");
	if (rsp_obj) {
		val_obj = json_object_object_get(rsp_obj,
						 "data_length");
		if (val_obj)
			rsp_data_len = json_object_get_int(val_obj);
		val_obj = json_object_object_get(rsp_obj, "result");
		if (val_obj)
			rsp_result = json_object_get_int(val_obj);
	}
	if (req_data_len)
		data_len = req_data_len;
	else
		data_len = rsp_data_len;

	msg = xzalloc(sizeof(*msg) + data_len);
	if (!msg)
		return NULL;
	*msg_len = sizeof(*msg) + data_len;
	if (req_data_len)
		msg->req.data_length = req_data_len;
	else
		msg->rsp.data_length = rsp_data_len;
	if (rsp_result != SD_RES_SUCCESS)
		msg->rsp.result = rsp_result;
	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);

		val_obj = json_object_iter_peek_value(&itb);
		if (!strcmp(key, "req")) {
			etcd_json_to_req(val_obj, &msg->req);
		} else if (!strcmp(key, "rsp")) {
			etcd_json_to_rsp(val_obj, &msg->rsp);
		} else if (!strcmp(key, "data")) {
			etcd_json_to_data(this_ctx, val_obj, &msg->data,
					  data_len);
		} else if (!strcmp(key, "node")) {
			if (node)
				strcpy(node->node_id,
				       json_object_get_string(val_obj));
		} else if (strcmp(key, "rsp") && strcmp(key, "event"))
			sd_warn("unhandled attribute '%s'", key);
		json_object_iter_next(&itb);
	}
	return msg;
}

static int lock_cmp(struct etcd_lock_entry *a, struct etcd_lock_entry *b)
{
	uint64_t a_id = (uint64_t)a->lock_id << 32 | a->lock_tag;
	uint64_t b_id = (uint64_t)b->lock_id << 32 | b->lock_tag;
	return intcmp(a_id, b_id);
}

static struct etcd_lock_entry *etcd_lock_create(uint32_t lock_id,
						uint32_t lock_tag)
{
	struct etcd_lock_entry *l, *lock = NULL;

	lock = xzalloc(sizeof(*lock));
	lock->lock_id = lock_id;
	lock->lock_tag = lock_tag;
	snprintf(lock->key, MAX_NODE_STR_LEN,
		 DEFAULT_BASE CLUSTER_ZNODE LOCK_ZNODE "%u/%u",
		 lock_id, lock_tag);
	/* Posted by etcd_lock_wakeup() once the lock is ours */
	sem_init(&lock->wait_wakeup, 0, 0);
	lock->current = false;
	sd_mutex_lock(&etcd_lock_mutex);

	l = rb_insert(&etcd_lock_tree, lock, rb, lock_cmp);
	if (l) {
		sd_err("duplicate lock entry '%u/%u'", lock_id, lock_tag);
		sem_destroy(&lock->wait_wakeup);
		free(lock);
		lock = NULL;
	}
	sd_mutex_unlock(&etcd_lock_mutex);

	return lock;
}

/*
 * Whether the claim 'lock' is the oldest one for its lock id, ie whether
 * this node holds the lock now. Claims are ordered by the create revision
 * of their keys: the lock tags are random, so ordering by key would let a
 * later claim overtake the one holding the lock.
 */
static bool etcd_lock_is_first(struct etcd_ctx *ctx,
			       struct etcd_lock_entry *lock)
{
	struct etcd_kv *kvs, *first = NULL;
	char prefix[MAX_NODE_STR_LEN];
	bool ret;
	int i, num_kvs;

	snprintf(prefix, sizeof(prefix),
		 DEFAULT_BASE CLUSTER_ZNODE LOCK_ZNODE "%u/", lock->lock_id);
	num_kvs = etcd_kv_range(ctx, prefix, &kvs);
	if (num_kvs <= 0) {
		if (num_kvs < 0)
			sd_err("failed to look up claims of lock %u, error %d",
			       lock->lock_id, num_kvs);
		return false;
	}
	for (i = 0; i < num_kvs; i++) {
		if (!first || kvs[i].create_revision < first->create_revision)
			first = &kvs[i];
	}
	ret = !strcmp(first->key, lock->key);
	etcd_kv_free(kvs, num_kvs);
	return ret;
}

/*
 * Called from the watcher thread for every change of the lock claims:
 * hand the locks this node is waiting for to their claimants once their
 * claim is the oldest one; the claim of the previous holder is gone then.
 */
static void etcd_lock_wakeup(struct etcd_ctx *ctx, bool deleted)
{
	struct etcd_lock_entry *lock;

	sd_mutex_lock(&etcd_lock_mutex);
	rb_for_each_entry(lock, &etcd_lock_tree, rb) {
		if (lock->current || !etcd_lock_is_first(ctx, lock))
			continue;
		lock->current = true;
		sd_debug("wakeup lock '%u/%u'", lock->lock_id, lock->lock_tag);
		sem_post(&lock->wait_wakeup);
	}
	sd_mutex_unlock(&etcd_lock_mutex);
}

static int etcd_notify(void *msg, size_t msg_len)
{
	struct vdi_op_message *op = (struct vdi_op_message *)msg;
	struct json_object *obj;
	int rc;

	obj = json_object_new_object();
	rc = etcd_msg_to_json(op, obj, op->data, msg_len - sizeof(*op));
	json_object_object_add(obj, "node",
			       json_object_new_string(this_node.node_id));
	if (rc == SD_RES_SUCCESS) {
		if (op->req.opcode == SD_OP_SHUTDOWN)
			rc = etcd_update_status(this_ctx, SD_STATUS_SHUTDOWN);
		if (!rc)
			rc = etcd_update_event(this_ctx, EVENT_NOTIFY, obj);
	}
	json_object_put(obj);
	return rc;
}

static int etcd_block(void)
{
	struct json_object *obj;
	int rc;

	obj = json_object_new_object();
	json_object_object_add(obj, "node",
			       json_object_new_string(this_node.node_id));
	rc = etcd_update_event(this_ctx, EVENT_BLOCK, obj);
	json_object_put(obj);
	return rc;
}

static int etcd_unblock(void *msg, size_t msg_len)
{
	struct vdi_op_message *op = (struct vdi_op_message *)msg;
	struct json_object *obj;
	int rc;

	obj = json_object_new_object();
	rc = etcd_msg_to_json(op, obj, op->data, msg_len - sizeof(*op));
	json_object_object_add(obj, "node",
			       json_object_new_string(this_node.node_id));
	if (rc == SD_RES_SUCCESS)
		rc = etcd_update_event(this_ctx, EVENT_UNBLOCK, obj);
	json_object_put(obj);
	return rc;
}

static void etcd_handle_join(struct etcd_ctx *ctx,
			     struct json_object *obj)
{
	struct cluster_info cinfo;
	struct rb_root sd_root;
	struct etcd_node joining, *node;
	int nr_nodes = 0, ret;
	bool is_master = false;
	enum etcd_status_type joining_status = STATUS_INVALID;

	memset(&cinfo, 0, sizeof(cinfo));
	memset(&joining, 0, sizeof(joining));
	joining.ctx = ctx;
	rb_init_node(&joining.rb);
	ret = etcd_json_to_cinfo(obj, &cinfo, &joining);
	if (!ret) {
		sd_warn("failed to parse cluster_info");
		return;
	}

	sd_mutex_lock(&etcd_node_mutex);
	etcd_build_node_list(ctx, &etcd_node_root);
	is_master = etcd_node_is_master(ctx, &etcd_node_root, &joining);
	sd_mutex_unlock(&etcd_node_mutex);
	if (!is_master) {
		/* Let's await master acking the join-request */
		sd_debug("node '%s' is not master", this_node.node_id);
		return;
	}
	INIT_RB_ROOT(&sd_root);
	sd_mutex_lock(&etcd_node_mutex);
	rb_for_each_entry(node, &etcd_node_root, rb) {
		if (!etcd_node_cmp(node, &joining)) {
			sd_debug("etcd node '%s' registered, status '%s'",
				 node->node_id,
				 etcd_status_names[node->status]);
			if (node->order)
				joining_status = node->status;
			continue;
		}
		if (rb_insert(&sd_root, &node->node, rb, node_cmp)) {
			sd_warn("duplicate node '%s' (%s), skipping",
				node->node_id, node_to_str(&node->node));
			continue;
		}
		nr_nodes++;
	}
	sd_mutex_unlock(&etcd_node_mutex);

	/*
	 * Join requests are re-sent until the node is accepted, so we might
	 * see several of them for the same node; only a node which is still
	 * registered and in 'join' state needs to be accepted.
	 */
	if (joining_status != STATUS_JOIN) {
		sd_debug("JOIN %s ignored, status '%s'", joining.node_id,
			 joining_status == STATUS_INVALID ? "unregistered" :
			 etcd_status_names[joining_status]);
		return;
	}
	sd_debug("JOIN %s, %d nodes", joining.node_id, nr_nodes);

	if (sd_join_handler(&joining.node, &sd_root, nr_nodes, &cinfo)) {
		struct json_object *cinfo_obj;

		/* Claim the node, in case another master raced with us */
		if (etcd_node_accept(ctx, joining.node_id) < 0)
			return;
		sd_debug("node '%s' is master now, %d nodes, status %d",
			 this_node.node_id, nr_nodes, cinfo.status);
		cinfo_obj = json_object_new_object();
		etcd_cinfo_to_json(&cinfo, cinfo_obj, &joining);
		etcd_update_event(ctx, EVENT_ACCEPT, cinfo_obj);
		json_object_put(cinfo_obj);
	}
}

static void etcd_handle_leave(struct etcd_ctx *ctx,
			      struct json_object *obj)
{
	struct json_object *node_obj;
	struct rb_root sd_root;
	struct etcd_node *node, *sd_node, leaving;
	int nr_nodes = 0;

	node_obj = json_object_object_get(obj, "node");
	if (!node_obj) {
		sd_warn("node object not found");
		return;
	}

	memset(&leaving, 0, sizeof(leaving));
	strcpy(leaving.node_id, json_object_get_string(node_obj));
	leaving.ctx = ctx;
	rb_init_node(&leaving.rb);
	sd_debug("LEAVE %s", leaving.node_id);
	sd_mutex_lock(&etcd_node_mutex);
	etcd_build_node_list(ctx, &etcd_node_root);
	node = rb_search(&etcd_node_root, &leaving, rb, etcd_node_cmp);
	if (node)
		rb_erase(&node->rb, &etcd_node_root);
	sd_mutex_unlock(&etcd_node_mutex);
	if (!node) {
		/*
		 * Not an error: a node may be removed twice, see
		 * etcd_handle_member_gone()
		 */
		sd_debug("leaving node '%s' not registered (any more)",
			 leaving.node_id);
		return;
	}
	rb_init_node(&node->rb);
	if (!etcd_node_cmp(&leaving, &this_node) &&
	    this_node.status != STATUS_LEAVE) {
		/*
		 * Removed from the cluster without having asked to leave
		 * (see etcd_leave()): the master found the keys of this
		 * node gone, as its lease had expired while it was
		 * stalled. See etcd_lease_refresh().
		 */
		sd_err("this node has been removed from the cluster, exiting");
		free(node);
		sd_kill_handler(&this_node.node);
		return;
	}
	/*
	 * A node which left won't unblock the cluster any more: drop its
	 * block requests, or the ones of the other nodes would wait behind
	 * them forever.
	 */
	block_event_list_del(&leaving);
	if (!etcd_node_cmp(&leaving, &this_node)) {
		struct etcd_lock_entry *lock;

		sd_debug("deleting node '%s'", this_node.node_id);
		etcd_node_delete(&this_node);

		sd_mutex_lock(&etcd_lock_mutex);
		rb_for_each_entry(lock, &etcd_lock_tree, rb) {
			sd_debug("deleting lock '%u/%u'",
				 lock->lock_id, lock->lock_tag);
			etcd_kv_delete(ctx, lock->key);
			sem_destroy(&lock->wait_wakeup);
			rb_erase(&lock->rb, &etcd_lock_tree);
			free(lock);
		}
		sd_mutex_unlock(&etcd_lock_mutex);
	}
	INIT_RB_ROOT(&sd_root);
	sd_mutex_lock(&etcd_node_mutex);
	rb_for_each_entry(sd_node, &etcd_node_root, rb) {
		if (rb_insert(&sd_root, &sd_node->node, rb, node_cmp)) {
			sd_warn("duplicate node '%s' (%s), skipping",
				sd_node->node_id, node_to_str(&sd_node->node));
			continue;
		}
		nr_nodes++;
	}
	sd_mutex_unlock(&etcd_node_mutex);
	sd_leave_handler(&node->node, &sd_root, nr_nodes);
	free(node);
}

/*
 * Build the members of the cluster after the node 'joining' was accepted:
 * the nodes in 'accept' state as of the revision of the ACCEPT event.
 *
 * The current registrations won't do.  Each sheep handles the event at a
 * different time, so they would disagree on the nodes which registered or
 * were accepted in between, and each would log a different epoch.  Worse,
 * the attributes of a node are separate keys, so a node in the middle of
 * registering itself shows up with no vnodes and no space.
 *
 * Returns true if 'members' holds them, to be freed with rb_destroy(),
 * or false if the revision is gone (compacted) and the current members
 * have to be used instead.
 */
static bool etcd_accepted_members(struct etcd_ctx *ctx, int64_t rev,
				  const struct etcd_node *joining,
				  struct rb_root *members)
{
	struct etcd_node *node;

	INIT_RB_ROOT(members);
	if (!rev || etcd_load_members(ctx, rev, members) < 0) {
		sd_warn("cannot read the members at revision %" PRId64
			", using the current ones", rev);
		rb_destroy(members, struct etcd_node, rb);
		return false;
	}
	rb_for_each_entry(node, members, rb) {
		if (node->status == STATUS_ACCEPT ||
		    !etcd_node_cmp(node, joining))
			continue;
		sd_debug("etcd node '%s' in status '%s' at revision %" PRId64
			 ", not a member", node->node_id,
			 etcd_status_names[node->status], rev);
		rb_erase(&node->rb, members);
		free(node);
	}
	return true;
}

static void etcd_handle_accept(struct etcd_ctx *ctx,
			       struct json_object *obj, int64_t rev)
{
	struct rb_root sd_root, members;
	struct etcd_node *node, key, *joining;
	struct cluster_info cinfo;
	int nr_nodes = 0, ret;
	bool snapshot;

	key.ctx = ctx;
	key.status = STATUS_ACCEPT;
	memset(&cinfo, 0, sizeof(cinfo));
	ret = etcd_json_to_cinfo(obj, &cinfo, &key);
	if (!ret) {
		sd_warn("failed to parse cluster info");
		return;
	}
	if (!etcd_node_cmp(&key, &this_node)) {
		sd_debug("local node has been accepted");
		etcd_node_status(ctx, STATUS_ACCEPT);
	}

	sd_mutex_lock(&etcd_node_mutex);
	etcd_build_node_list(ctx, &etcd_node_root);
	joining = rb_search(&etcd_node_root, &key, rb, etcd_node_cmp);
	if (!joining) {
		sd_mutex_unlock(&etcd_node_mutex);
		sd_warn("etcd node '%s' not registered",
			key.node_id);
		return;
	}

	snapshot = etcd_accepted_members(ctx, rev, joining, &members);

	INIT_RB_ROOT(&sd_root);
	rb_for_each_entry(node, snapshot ? &members : &etcd_node_root, rb) {
		if (rb_insert(&sd_root, &node->node, rb, node_cmp)) {
			sd_warn("duplicate node '%s' (%s), skipping",
				node->node_id, node_to_str(&node->node));
			continue;
		}
		nr_nodes ++;
	}
	sd_mutex_unlock(&etcd_node_mutex);
	if (!etcd_node_cmp(joining, &this_node) &&
	    (etcd_cinfo.status != cinfo.status ||
	     etcd_cinfo.ctime != cinfo.ctime ||
	     etcd_cinfo.proto_ver != cinfo.proto_ver ||
	     etcd_cinfo.disable_recovery != cinfo.disable_recovery ||
	     etcd_cinfo.nr_nodes != cinfo.nr_nodes ||
	     etcd_cinfo.epoch != cinfo.epoch ||
	     etcd_cinfo.flags != cinfo.flags ||
	     etcd_cinfo.nr_copies != cinfo.nr_copies ||
	     etcd_cinfo.copy_policy != cinfo.copy_policy ||
	     etcd_cinfo.block_size_shift != cinfo.block_size_shift)) {
		sd_debug("updating etcd cinfo");
		etcd_update_from_cinfo(ctx, &cinfo);
	}

	sd_debug("ACCEPT %s, %d nodes, status %d",
		 joining->node_id, nr_nodes, cinfo.status);

	sd_accept_handler(&joining->node, &sd_root, nr_nodes, &cinfo);
	if (snapshot)
		rb_destroy(&members, struct etcd_node, rb);
}

static void etcd_kick_block_event(void)
{
	struct etcd_block_node *block;

	sd_mutex_lock(&etcd_block_mutex);
	if (!list_empty(&etcd_block_list)) {
		block = list_first_entry(&etcd_block_list,
					 typeof(*block), list);
		if (!block->callbacked) {
			struct etcd_node *node =
				etcd_get_node_from_list(block->node_id);
			if (!node)
				sd_warn("blocked node %s not registered",
					block->node_id);
			else
				block->callbacked =
					sd_block_handler(&node->node);
		}
	}
	sd_mutex_unlock(&etcd_block_mutex);
}

static void etcd_handle_block(struct etcd_ctx *ctx,
			      struct json_object *obj)
{
	struct etcd_block_node *block;
	struct etcd_node *node = NULL;
	struct json_object *node_obj;

	node_obj = json_object_object_get(obj, "node");
	if (!node_obj) {
		sd_warn("failed to retrieve 'node' object");
		return;
	}
	block = xzalloc(sizeof(*block));
	INIT_LIST_NODE(&block->list);
	strcpy(block->node_id, json_object_get_string(node_obj));
	block->callbacked = false;
	sd_debug("BLOCK %s", block->node_id);

	sd_mutex_lock(&etcd_block_mutex);
	list_add_tail(&block->list, &etcd_block_list);

	block = list_first_entry(&etcd_block_list, typeof(*block), list);
	if (!block->callbacked) {
		node = etcd_get_node_from_list(block->node_id);
		if (!node)
			sd_warn("blocked node %s not registered",
				block->node_id);
		else
			block->callbacked =
				sd_block_handler(&node->node);
	}
	sd_mutex_unlock(&etcd_block_mutex);
}

static void etcd_handle_unblock(struct etcd_ctx *ctx,
				struct json_object *obj)
{
	struct etcd_node unblock, *node = NULL;
	struct etcd_block_node *block = NULL;
	struct vdi_op_message *msg;
	size_t msg_len = 0;

	msg = etcd_json_to_msg(obj, &unblock, &msg_len);
	if (!msg) {
		sd_warn("failed to deserialize json");
		return;
	}
	sd_debug("UNBLOCK %s", unblock.node_id);
	sd_mutex_lock(&etcd_block_mutex);
	if (!list_empty(&etcd_block_list) &&
	    (block = list_first_entry(&etcd_block_list,
				      typeof(*block), list))) {
		if (strcmp(block->node_id, unblock.node_id)) {
			/*
			 * Only the node at the head can unblock the
			 * cluster. A node which left with a block request
			 * still running might send its UNBLOCK after its
			 * LEAVE removed the request, see etcd_handle_leave().
			 */
			sd_warn("UNBLOCK from %s, but %s is blocking, "
				"ignoring", unblock.node_id, block->node_id);
			sd_mutex_unlock(&etcd_block_mutex);
			free(msg);
			return;
		}
		list_del(&block->list);
		node = etcd_get_node_from_list(block->node_id);
		if (!node)
			sd_warn("unblocked node %s not registered",
				block->node_id);
		free(block);
	}
	sd_mutex_unlock(&etcd_block_mutex);
	if (node)
		sd_notify_handler(&node->node, (void *)msg, msg_len);

	free(msg);
}

static void etcd_handle_notify(struct etcd_ctx *ctx,
			       struct json_object *obj)
{
	struct etcd_node notify, *node;
	struct vdi_op_message *msg;
	size_t msg_len = 0;

	memset(&notify, 0, sizeof(notify));
	notify.ctx = ctx;
	rb_init_node(&notify.rb);
	msg = etcd_json_to_msg(obj, &notify, &msg_len);
	if (!msg) {
		sd_warn("failed to deserialize json");
		return;
	}
	sd_debug("NOTIFY %s", notify.node_id);
	sd_mutex_lock(&etcd_node_mutex);
	node = rb_search(&etcd_node_root, &notify, rb, etcd_node_cmp);
	sd_mutex_unlock(&etcd_node_mutex);
	if (!node) {
		sd_warn("notify node not registered");
		free(msg);
		return;
	}
	sd_notify_handler(&node->node, (void *)msg, msg_len);
	free(msg);
}

static void etcd_handle_update_node(struct etcd_ctx *ctx,
				    struct json_object *obj)
{
	struct json_object *node_obj;
	struct etcd_node update, *node;

	node_obj = json_object_object_get(obj, "node");
	if (!node_obj) {
		sd_warn("failed to retrieve 'node' object");
		return;
	}
	memset(&update, 0, sizeof(update));
	update.ctx = ctx;
	rb_init_node(&update.rb);
	strcpy(update.node_id, json_object_get_string(node_obj));
	sd_debug("UPDATE NODE %s", update.node_id);
	sd_mutex_lock(&etcd_node_mutex);
	etcd_build_node_list(this_ctx, &etcd_node_root);

	node = rb_search(&etcd_node_root, &update, rb, etcd_node_cmp);
	sd_mutex_unlock(&etcd_node_mutex);
	if (!node) {
		sd_warn("update node not registered");
		return;
	}
	sd_update_node_handler(&node->node);
}

/*
 * Have the node 'node_id', whose keys have disappeared from etcd, leave
 * the cluster: by a LEAVE event like the one etcd_leave() sends, so that
 * every node handles it at the same point in the event sequence. Only if
 * the node hasn't registered again in the meantime, atomically: a
 * restarted node registers before it sends its JOIN event, so the LEAVE
 * either goes before that JOIN, or not at all.
 */
static void etcd_leave_expired(struct etcd_ctx *ctx, const char *node_id)
{
	struct json_object *obj;
	const char *json_str;
	char *cmp_key;
	int rc;

	if (asprintf(&cmp_key, DEFAULT_BASE MEMBER_ZNODE "%s/addr",
		     node_id) < 0)
		return;
	obj = json_object_new_object();
	json_object_object_add(obj, "node", json_object_new_string(node_id));
	json_object_object_add(obj, "event",
			       json_object_new_string(etcd_event_names[EVENT_LEAVE]));
	json_str = json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PLAIN);

	rc = etcd_kv_txn_put_if_absent(ctx, cmp_key,
				       DEFAULT_BASE CLUSTER_ZNODE EV_ZNODE,
				       json_str, strlen(json_str));
	if (!rc)
		sd_notice("node '%s' is gone from etcd, removing it from "
			  "the cluster", node_id);
	else if (rc == -EEXIST)
		sd_info("node '%s' has registered again, not removing it",
			node_id);
	else
		sd_err("failed to remove node '%s' from the cluster, "
		       "error %d", node_id, rc);
	json_object_put(obj);
	free(cmp_key);
}

/*
 * The keys of a node have been deleted from etcd (see
 * etcd_member_watch_cb()). If it left the cluster, that's it. If it
 * crashed, its lease has expired, and it has to be removed from the
 * cluster: until then, every request to it fails and is retried forever.
 *
 * The master does that, for every node in the node list (see
 * etcd_build_node_list()) whose keys are gone -- not just the one this
 * event is about: had the master itself crashed before getting around to
 * a node, the next one catches up on the master's own event. A node which
 * left properly is gone from the node list already (etcd_handle_leave()).
 * Should two nodes consider themselves master for a moment, the second
 * LEAVE for a node is ignored (etcd_handle_leave() again).
 */
static void etcd_handle_member_gone(struct etcd_ctx *ctx,
				    struct etcd_event *ev)
{
	struct etcd_node *node, *master = NULL;
	char (*gone)[MAX_NODE_STR_LEN] = NULL;
	int nr_gone = 0, i;

	sd_debug("member key '%s' deleted, revision %"PRId64,
		 ev->key, ev->mod_revision);

	sd_mutex_lock(&etcd_node_mutex);
	etcd_build_node_list(ctx, &etcd_node_root);
	rb_for_each_entry(node, &etcd_node_root, rb) {
		if (node->is_master)
			master = node;
	}
	if (master && !etcd_node_cmp(master, &this_node)) {
		rb_for_each_entry(node, &etcd_node_root, rb) {
			/* order is the revision of the 'addr' key, or 0 */
			if (node->order || !etcd_node_cmp(node, &this_node))
				continue;
			gone = xrealloc(gone, (nr_gone + 1) * sizeof(*gone));
			pstrcpy(gone[nr_gone++], sizeof(*gone), node->node_id);
		}
	}
	sd_mutex_unlock(&etcd_node_mutex);

	for (i = 0; i < nr_gone; i++)
		etcd_leave_expired(ctx, gone[i]);
	free(gone);
}

/*
 * Dispatch a single event.  Must run in the main thread: the group handlers
 * called from here update main-thread-only state (current_vnode_info,
 * current_rinfo, ...), and the epoch bump in sd_leave_handler() is only
 * atomic with respect to request processing if both happen in the same
 * thread.
 */
static void etcd_handle_event(struct etcd_ctx *ctx, struct etcd_event *ev)
{
	struct json_object *obj, *event_obj;
	const char *event;
	char *key;
	enum etcd_event_type type = EVENT_UPDATE_NODE;
	int i;

	if (!strncmp(ev->key, DEFAULT_BASE MEMBER_ZNODE,
		     strlen(DEFAULT_BASE MEMBER_ZNODE))) {
		etcd_handle_member_gone(ctx, ev);
		return;
	}

	key = strrchr(ev->key, '/');
	if (!key) {
		sd_debug("skipping updates to '%s'", ev->key);
		return;
	}
	key++;
	if (strcmp(key, EV_ZNODE)) {
		unsigned long val;

		if (!strcmp(key, "status")) {
			enum sd_status status;

			status = sd_string_to_status(ev->value);
			if (status != SD_STATUS_INVALID &&
			    etcd_cinfo.status != status) {
				sd_debug("update status to '%s' (%d)",
					 ev->value, status);
				etcd_cinfo.status = status;
			}
			return;
		}
		if (!strcmp(key, "default_store")) {
			if (ev->value_len)
				strcpy((char *)etcd_cinfo.default_store,
				       ev->value);
			return;
		}
		val = strtoul(ev->value, NULL, 10);
		if (!strcmp(key, "proto_ver"))
			etcd_cinfo.proto_ver = val;
		UPDATE_CINFO_FROM_ETCD(&etcd_cinfo, disable_recovery,
				       key, val);
		UPDATE_CINFO_FROM_ETCD(&etcd_cinfo, nr_nodes, key, val);
		UPDATE_CINFO_FROM_ETCD(&etcd_cinfo, epoch, key, val);
		UPDATE_CINFO_FROM_ETCD(&etcd_cinfo, ctime, key, val);
		UPDATE_CINFO_FROM_ETCD(&etcd_cinfo, flags, key, val);
		UPDATE_CINFO_FROM_ETCD(&etcd_cinfo, nr_copies, key, val);
		UPDATE_CINFO_FROM_ETCD(&etcd_cinfo, copy_policy, key, val);
		UPDATE_CINFO_FROM_ETCD(&etcd_cinfo, block_size_shift,
				       key, val);
		else
			sd_debug("skipping updates to '%s'", key);
		return;
	}
	if (ev->value_len) {
		obj = json_tokener_parse(ev->value);
		if (!obj) {
			sd_warn("failed to parse value '%s'", ev->value);
			return;
		}
	} else {
		obj = json_object_new_object();
	}
	event_obj = json_object_object_get(obj, "event");
	if (!event_obj) {
		sd_warn("no event specified");
		json_object_put(obj);
		return;
	}
	event = json_object_get_string(event_obj);
	if (!event)
		return;

	for (i = 0; i < ARRAY_SIZE(etcd_event_names); i++) {
		if (!etcd_event_names[i])
			continue;
		if (!strcmp(event, etcd_event_names[i])) {
			type = i;
			break;
		}
	}
	sd_debug("event %s (%d) value '%s' deleted %d created %lu mod %lu",
		 event, type, ev->value_len ? ev->value : "{}",
		 ev->deleted, ev->create_revision, ev->mod_revision);

	switch (type) {
	case EVENT_JOIN:
		etcd_handle_join(ctx, obj);
		break;
	case EVENT_ACCEPT:
		etcd_handle_accept(ctx, obj, ev->mod_revision);
		break;
	case EVENT_LEAVE:
		etcd_handle_leave(ctx, obj);
		break;
	case EVENT_BLOCK:
		etcd_handle_block(ctx, obj);
		break;
	case EVENT_UNBLOCK:
		etcd_handle_unblock(ctx, obj);
		break;
	case EVENT_NOTIFY:
		etcd_handle_notify(ctx, obj);
		break;
	case EVENT_UPDATE_NODE:
		etcd_handle_update_node(ctx, obj);
		break;
	default:
		sd_err("invalid event '%s'", ev->key);
		return;
	}
	json_object_put(obj);
	etcd_kick_block_event();
}

static void etcd_event_free(struct etcd_event *ev)
{
	free(ev->key);
	free(ev->value);
	free(ev);
}

/*
 * Drain the event queue from the main event loop, one event per wakeup, so
 * that a long-running handler doesn't starve the rest of the loop.
 */
static void etcd_event_handler(int fd, int events, void *data)
{
	struct etcd_event *ev = NULL;
	bool more;

	if (events & EPOLLHUP) {
		sd_err("etcd driver received EPOLLHUP event, exiting.");
		log_close();
		exit(1);
	}

	eventfd_xread(fd);

	sd_mutex_lock(&etcd_event_mutex);
	if (!list_empty(&etcd_event_list)) {
		ev = list_first_entry(&etcd_event_list, typeof(*ev), list);
		list_del(&ev->list);
	}
	more = !list_empty(&etcd_event_list);
	sd_mutex_unlock(&etcd_event_mutex);

	if (ev) {
		etcd_handle_event(this_ctx, ev);
		etcd_event_free(ev);
	}
	if (more)
		/* More events pending, kick ourselves again. */
		eventfd_xwrite(fd, 1);
}

/*
 * Called from the watcher thread.  Everything but the lock wakeup is handed
 * over to the main thread; see etcd_handle_event().
 */
static void etcd_event_watch_cb(void *arg, struct etcd_kv *kv)
{
	struct etcd_ctx *ctx = arg;
	struct etcd_event *ev;
	char *base;

	base = kv->key + strlen(DEFAULT_BASE CLUSTER_ZNODE);
	if (!strncmp(base, LOCK_ZNODE, strlen(LOCK_ZNODE))) {
		/*
		 * Lock wakeups only touch driver-local state, and the waiter
		 * is a worker thread blocked in etcd_lock().  Handle them
		 * here; queueing them would add latency for no gain.
		 */
		etcd_lock_wakeup(ctx, kv->deleted);
		return;
	}

	ev = xzalloc(sizeof(*ev));
	INIT_LIST_NODE(&ev->list);
	ev->key = xstrdup(kv->key);
	/* Handlers treat the value as a string, so always NUL-terminate. */
	ev->value = xzalloc(kv->value_len + 1);
	if (kv->value_len)
		memcpy(ev->value, kv->value, kv->value_len);
	ev->value_len = kv->value_len;
	ev->create_revision = kv->create_revision;
	ev->mod_revision = kv->mod_revision;
	ev->deleted = kv->deleted;

	sd_mutex_lock(&etcd_event_mutex);
	list_add_tail(&ev->list, &etcd_event_list);
	sd_mutex_unlock(&etcd_event_mutex);

	eventfd_xwrite(etcd_efd, 1);
}

static uint32_t etcd_lock(uint32_t lock_id)
{
	struct etcd_lock_entry *lock;
	uint32_t lock_tag;
	int ret;

	/* A lock tag of 0 means failure */
	do {
		lock_tag = random();
	} while (!lock_tag);
	lock = etcd_lock_create(lock_id, lock_tag);

	if (!lock) {
		sd_err("failed to acquire lock entry for '%u'", lock_id);
		return 0;
	}

	ret = etcd_kv_new(this_ctx, lock->key, this_node.node_id,
			 strlen(this_node.node_id));
	if (ret < 0) {
		sd_err("failed to create lock '%u/%u', error %d",
		       lock->lock_id, lock->lock_tag, ret);
		sd_mutex_lock(&etcd_lock_mutex);
		rb_erase(&lock->rb, &etcd_lock_tree);
		sd_mutex_unlock(&etcd_lock_mutex);
		sem_destroy(&lock->wait_wakeup);
		free(lock);
		return 0;
	}

	sd_debug("waiting for lock '%u/%u", lock->lock_id, lock->lock_tag);
	sem_wait(&lock->wait_wakeup);
	sd_debug("granted lock '%u/%u'", lock->lock_id, lock->lock_tag);
	return lock_tag;
}

static void etcd_unlock(uint32_t lock_id, uint32_t lock_tag)
{
	struct etcd_lock_entry l, *lock = NULL;
	int ret;

	sd_mutex_lock(&etcd_lock_mutex);
	l.lock_id = lock_id;
	l.lock_tag = lock_tag;
	lock = rb_search(&etcd_lock_tree, &l, rb, lock_cmp);
	if (lock)
		rb_erase(&lock->rb, &etcd_lock_tree);
	sd_mutex_unlock(&etcd_lock_mutex);
	if (!lock) {
		sd_err("failed to lookup lock '%u/%u'", lock_id, lock_tag);
		return;
	}
	ret = etcd_kv_delete(this_ctx, lock->key);
	if (ret) {
		sd_err("failed to delete lock '%s', error %d",
		       lock->key, ret);
		return;
	}
	sem_destroy(&lock->wait_wakeup);
	free(lock);
}

static void delete_conn(void *arg)
{
	struct etcd_conn_ctx *conn = arg;

	etcd_conn_delete(conn);
}

/*
 * Watch the keys below 'prefix', calling 'cb' for every change (with
 * 'no_put', for deletions only) from the watcher thread; doesn't return.
 */
static void etcd_watch_loop(struct etcd_ctx *ctx, const char *prefix,
			    void (*cb)(void *arg, struct etcd_kv *kv),
			    bool no_put)
{
	struct etcd_conn_ctx *conn = NULL;
	struct etcd_kv_event ev;
	int64_t start_revision = 0;
	int ret;

	conn = etcd_conn_create(ctx);
	if (!conn) {
		pthread_exit(NULL);
	}
	etcd_conn_set_read_timeout(conn, ETCD_WATCH_READ_TIMEOUT);
	pthread_cleanup_push(delete_conn, conn);

	memset(&ev, 0, sizeof(ev));
	ev.ev_revision = start_revision;
	ev.watch_cb = cb;
	ev.watch_arg = conn->ctx;
	ev.no_put = no_put;

	for (;;) {
		ret = etcd_kv_watch(conn, prefix, &ev, pthread_self());
		if (ret) {
			if (ret == -EIO || ret == -ETIME) {
				/*
				 * Reconnect and resume from ev_revision
				 * (left as-is, tracking the last event we
				 * actually saw) rather than resetting it to
				 * 0: a reset makes the new watch start from
				 * "now", silently skipping any membership
				 * event (BLOCK/UNBLOCK/JOIN) that landed in
				 * etcd during the gap, which desyncs this
				 * node's view of the join/recovery protocol
				 * forever since those messages are not
				 * independently re-queryable. etcd keeps
				 * enough history for this to just work
				 * unless the gap was compacted away, in
				 * which case the server fails the request
				 * and we fall through to the handler below.
				 */
				sd_debug("watch error, reconnecting from revision %"
					PRId64, ev.ev_revision);
			} else
				break;
		}
	}
	if (ret) {
		sd_warn("etcd_kv_watch of '%s' failed, error %d (%s)\n",
			prefix, ret, strerror(-ret));
		sd_kill_handler(&this_node.node);
	}
	pthread_cleanup_pop(1);

	ret = pthread_detach(pthread_self());
	if (ret)
		sd_err("%s", strerror(ret));
	pthread_exit(NULL);
}

static void *etcd_event_watcher(void *arg)
{
	etcd_watch_loop(arg, DEFAULT_BASE CLUSTER_ZNODE,
			etcd_event_watch_cb, false);
	return NULL;
}

/*
 * Called from the member watcher thread for the deletion of a member key.
 * The keys of a node are attached to its lease, so they are deleted when
 * the node leaves -- or when its lease expires because it crashed, which
 * nothing else would ever tell us about. All keys of a node go at once,
 * just look at one of them; see etcd_handle_member_gone().
 */
static void etcd_member_watch_cb(void *arg, struct etcd_kv *kv)
{
	struct etcd_event *ev;
	const char *attr;

	attr = strrchr(kv->key, '/');
	if (!kv->deleted || !attr || strcmp(attr, "/addr"))
		return;

	ev = xzalloc(sizeof(*ev));
	INIT_LIST_NODE(&ev->list);
	ev->key = xstrdup(kv->key);
	ev->value = xzalloc(1);
	ev->mod_revision = kv->mod_revision;
	ev->deleted = true;

	sd_mutex_lock(&etcd_event_mutex);
	list_add_tail(&ev->list, &etcd_event_list);
	sd_mutex_unlock(&etcd_event_mutex);

	eventfd_xwrite(etcd_efd, 1);
}

/*
 * Only deletions are watched, filtered on the server: member keys are
 * deleted only when a node leaves, so this costs next to nothing however
 * large or busy the cluster is.
 */
static void *etcd_member_watcher(void *arg)
{
	etcd_watch_loop(arg, DEFAULT_BASE MEMBER_ZNODE,
			etcd_member_watch_cb, true);
	return NULL;
}

static void etcd_lease_refresh(void *arg)
{
	unsigned int interval = this_ctx->ttl * 500;
	uint64_t start;
	int ret;

	if (etcd_cinfo.status == SD_STATUS_SHUTDOWN ||
	    etcd_cinfo.status == SD_STATUS_KILLED)
		return;

	start = clock_get_monotonic();
	ret = etcd_lease_keepalive(this_ctx);
	if (!ret)
		sys_lease_renewed(start, this_ctx->ttl);
	else if (ret == -EKEYEXPIRED) {
		/*
		 * The lease has expired before we got around to refresh
		 * it -- this node must have been stalled -- so etcd dropped
		 * all keys attached to it, and the master removes this node
		 * from the cluster, if it hasn't already (see
		 * etcd_handle_member_gone()). Registering again here would
		 * at best be undone by that LEAVE, and at worst have the
		 * other nodes take this node back into the cluster without
		 * a join, while this node considers itself gone. Like for
		 * an expired zookeeper session, this node is out: stop, and
		 * rejoin properly when restarted.
		 */
		sd_err("lease expired, this node has been removed from the "
		       "cluster, exiting");
		sd_kill_handler(&this_node.node);
		return;
	} else {
		sd_err("failed to refresh lease, error %d", ret);
		/*
		 * Try again soon: waiting for another half term would
		 * have this node refuse I/O for no good reason when the
		 * lease server was only briefly unreachable, see
		 * sys_lease_expired().
		 */
		interval = MIN(interval, 1000);
	}

	/*
	 * Always re-arm the timer; giving up here would leave the node
	 * running without ever refreshing its lease again.
	 */
	add_timer(arg, interval);
}

/*
 * A join request is evaluated exactly once, by whichever node is the master
 * at that time.  If that master is dead but its lease hasn't expired yet (eg
 * after a SIGKILL) nobody will ever accept the request, so re-send it until
 * we are accepted.  Duplicates are filtered out by etcd_handle_join().
 */
static struct json_object *etcd_join_obj;
static struct timer etcd_join_timer;
static bool etcd_join_timer_armed;

#define ETCD_JOIN_RETRY_MS (this_ctx->ttl * 250)

static void etcd_join_retry(void *arg)
{
	etcd_join_timer_armed = false;
	if (!etcd_join_obj)
		return;
	if (this_node.status != STATUS_JOIN ||
	    etcd_cinfo.status == SD_STATUS_SHUTDOWN ||
	    etcd_cinfo.status == SD_STATUS_KILLED) {
		json_object_put(etcd_join_obj);
		etcd_join_obj = NULL;
		return;
	}
	sd_info("node '%s' not accepted yet, re-sending join request",
		this_node.node_id);
	if (etcd_update_event(this_ctx, EVENT_JOIN, etcd_join_obj) < 0)
		sd_err("node '%s' failed to re-send 'JOIN' event",
		       this_node.node_id);
	etcd_join_timer_armed = true;
	add_timer(arg, ETCD_JOIN_RETRY_MS);
}

static int etcd_join(const struct sd_node *myself,
		     void *opaque, size_t opaque_len)
{
	int ret;
	struct cluster_info *cinfo = opaque;
	struct json_object *cinfo_obj;
	static sd_thread_t watch_thr, member_watch_thr;

	this_node.node = *myself;
	this_node.status = STATUS_JOIN;
	cinfo->proto_ver = SD_SHEEP_PROTO_VER;

	etcd_cinfo_download(this_ctx, &etcd_cinfo);
	if ((!cinfo->ctime && etcd_cinfo.ctime) ||
	    cinfo->epoch > etcd_cinfo.epoch)
		etcd_set_from_cinfo(cinfo);

	sd_info("node %s id %s", this_ctx->node_name, this_ctx->node_id);
	ret = sd_thread_create("etcd-watch", &watch_thr,
			       etcd_event_watcher, this_ctx);
	if (ret) {
		sd_err("failed to start etcd, error %d", ret);
		ret = -1;
	}
	ret = sd_thread_create("etcd-member", &member_watch_thr,
			       etcd_member_watcher, this_ctx);
	if (ret) {
		sd_err("failed to start etcd member watcher, error %d", ret);
		ret = -1;
	}

	sd_mutex_lock(&etcd_node_mutex);
	etcd_build_node_list(this_ctx, &etcd_node_root);
	sd_mutex_unlock(&etcd_node_mutex);

	ret = etcd_node_upload();
	if (ret < 0) {
		if (ret == -EEXIST)
			sd_err("Previous etcd key exist, shoot myself. Please "
			       "wait for %d seconds to join me again.",
			       etcd_timeout);
		exit(1);
	}
	cinfo_obj = json_object_new_object();
	etcd_cinfo_to_json(cinfo, cinfo_obj, &this_node);
	ret = etcd_update_event(this_ctx, EVENT_JOIN, cinfo_obj);
	if (ret < 0) {
		sd_err("node '%s' failed to update 'JOIN' event",
		       this_node.node_id);
		etcd_node_delete(&this_node);
		memset(&this_node.node, 0, sizeof(this_node.node));
		json_object_put(cinfo_obj);
		return ret;
	}

	/* Keep the request around for etcd_join_retry() */
	if (etcd_join_obj)
		json_object_put(etcd_join_obj);
	etcd_join_obj = cinfo_obj;
	if (!etcd_join_timer_armed) {
		etcd_join_timer.callback = etcd_join_retry;
		etcd_join_timer.data = &etcd_join_timer;
		etcd_join_timer_armed = true;
		add_timer(&etcd_join_timer, ETCD_JOIN_RETRY_MS);
	}
	return ret;
}

static int etcd_leave(void)
{
	int rc;
	struct json_object *node_obj;

	sd_info("leaving from cluster");
	etcd_node_status(this_ctx, STATUS_LEAVE);
	node_obj = json_object_new_object();
	json_object_object_add(node_obj, "node",
			       json_object_new_string(this_node.node_id));
	block_event_list_del(&this_node);
	rc = etcd_update_event(this_ctx, EVENT_LEAVE, node_obj);
	json_object_put(node_obj);
	etcd_node_delete(&this_node);
	return rc;
}

static int etcd_cluster_init(const char *option)
{
	char *hosts, *to, *p;
	uint64_t start;
	int ret = 0;
	char *addr = NULL;
	static struct timer t = {
		.callback = etcd_lease_refresh,
		.data = &t,
	};

	if (!option) {
		sd_err("You must specify etcd client address.");
		return -1;
	}

	if (option) {
		hosts = strtok((char *)option, "=");
		if ((to = strtok(NULL, "="))) {
			if (sscanf(to, "%u", &etcd_timeout) != 1) {
				sd_err("Invalid parameter for timeout");
				return -1;
			}
			p = strstr(hosts, "timeout");
			*--p = '\0';
		}
		addr = strdup(hosts);
	}
	this_ctx = etcd_init(addr, NULL, etcd_timeout);
	if (!this_ctx) {
		sd_err("failed to initialize etcd '%s'",
		       addr ? addr: "localhost");
		ret = -1;
		goto out;
	}

	/*
	 * Set up the event queue before the watcher thread is started in
	 * etcd_join(), so that no event can be dropped.
	 */
	etcd_efd = eventfd(0, EFD_NONBLOCK);
	if (etcd_efd < 0) {
		sd_err("failed to create an event fd: %m");
		ret = -1;
		goto out;
	}
	ret = register_event(etcd_efd, etcd_event_handler, NULL);
	if (ret) {
		sd_err("failed to register etcd event handler (%d)", ret);
		ret = -1;
		goto out;
	}

	start = clock_get_monotonic();
	ret = etcd_lease_grant(this_ctx);
	if (ret < 0) {
		sd_err("no lease granted, error %d", ret);
		goto out;
	}
	sys_lease_renewed(start, this_ctx->ttl);
	add_timer(&t, this_ctx->ttl * 500);
	this_node.ctx = this_ctx;
	this_node.status = STATUS_INIT;
	strcpy(this_node.node_id, this_ctx->node_name);

	ret = etcd_wait_for_node(this_ctx);
	if (ret < 0) {
		sd_err("node busy, not starting");
		goto out;
	}

	etcd_cinfo_init(this_ctx);

out:
	if (addr)
		free(addr);
	return ret < 0 ? ret : 0;
}

static inline int etcd_node_update(struct sd_node *node)
{
	int rc = 0;
#ifdef HAVE_DISKVNODES
	int i;
#endif

	ETCD_UPDATE_NODE_INT(&this_node, node, zone);
	ETCD_UPDATE_NODE_INT(&this_node, node, nr_vnodes);
	ETCD_UPDATE_NODE_INT(&this_node, node, space);
#ifdef HAVE_DISKVNODES
	for (i = 0; i < DISK_MAX; i++) {
		struct disk_info *di = &node->disks[i];

		if (!di->disk_id)
			continue;
		rc = etcd_node_disk_update(&this_node, di, i);
		if (rc < 0)
			goto err;
	}
#endif
	return 0;
}

static int etcd_update_node(struct sd_node *node)
{
	struct json_object *obj;
	struct etcd_node *n, *found = NULL;
	int rc;

	if (etcd_node_update(node) < 0)
		return SD_RES_INCOMPLETE;

	sd_mutex_lock(&etcd_node_mutex);
	etcd_build_node_list(this_ctx, &etcd_node_root);
	sd_mutex_unlock(&etcd_node_mutex);

	rb_for_each_entry(n, &etcd_node_root, rb) {
		if (!node_cmp(&n->node, node)) {
			found = n;
			break;
		}
	}
	if (!found) {
		sd_warn("node not registered");
		return SD_RES_NOT_FOUND;
	}
	obj = json_object_new_object();
	json_object_object_add(obj, "node",
			       json_object_new_string(found->node_id));
	rc = etcd_update_event(this_ctx, EVENT_UPDATE_NODE, obj);
	json_object_put(obj);
	return rc;
}

static int etcd_get_local_addr(uint8_t *bytes)
{
	char port[16];
	struct addrinfo hints, *ai, *aip;
	int ret;

	sprintf(port, "%d", this_ctx->port);
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;

	sd_debug("resolving %s:%d", this_ctx->host, this_ctx->port);
	ret = getaddrinfo(this_ctx->host, port, &hints, &ai);
	if (ret != 0) {
		sd_warn("getaddrinfo on %s:%d failed: %s",
			this_ctx->host, this_ctx->port, gai_strerror(ret));
		return -EINVAL;
	}
	if (!ai) {
		sd_warn("no results from getaddrinfo()");
		return -EHOSTUNREACH;
	}
	for (aip = ai; aip != NULL; aip = aip->ai_next) {
		struct sockaddr_in *sin;

		if (aip->ai_family != AF_INET)
			continue;
		sin = (struct sockaddr_in *)aip->ai_addr;
		memset(bytes, 0, 12);
		memcpy(bytes + 12, &sin->sin_addr, 4);
		break;
	}
	freeaddrinfo(ai);
	return 0;
}

static struct cluster_driver cdrv_etcd = {
	.name       = "etcd",

	.init       = etcd_cluster_init,
	.join       = etcd_join,
	.leave      = etcd_leave,
	.notify     = etcd_notify,
	.block      = etcd_block,
	.unblock    = etcd_unblock,
	.lock         = etcd_lock,
	.unlock       = etcd_unlock,
	.update_node  = etcd_update_node,
	.get_local_addr = etcd_get_local_addr,
};

cdrv_register(cdrv_etcd);
