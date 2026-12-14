/*
 * The administration API of sheepdog: the commands of dog as JSON documents
 * below /<prefix>/api, see openapi.json (served at /<prefix>/api/docs) for
 * their description.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#include <ctype.h>
#include <time.h>
#include <uuid/uuid.h>

#include "http.h"
#include "sheep_priv.h"
#include "json.h"
#include "fec.h"
#include "strbuf.h"
#include "base64.h"
#include "option.h"
#include <crypt.h>
#ifdef HAVE_CRYPTO
#include "crypto.h"
#include "crc32.h"
#endif

#define API_PATH "api"
#define API_MAX_SEGS 6

#ifndef UUID_STR_LEN
#define UUID_STR_LEN 37
#endif

static const char openapi_doc[] =
#include "openapi.inc"
;

static const char * const api_loglevels[] = {
	"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
};

/* Responses */

static void api_reply_buf(struct http_request *req, enum http_status status,
			  const char *type, const void *buf, size_t len)
{
	req->data_length = len;
	http_response_header_type(req, status, type);
	http_request_write(req, buf, len);
}

/* Send 'obj' as the document of the response, and drop it */
static void api_reply(struct http_request *req, enum http_status status,
		      struct json_object *obj)
{
	const char *str = json_object_to_json_string_ext(obj,
			JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE);

	api_reply_buf(req, status, "application/json", str, strlen(str));
	json_object_put(obj);
}

static void api_error(struct http_request *req, enum http_status status,
		      const char *msg)
{
	struct json_object *obj = json_object_new_object();

	JSON_ADD_STRING(obj, "error", msg);
	api_reply(req, status, obj);
}

/* The error of a sheepdog request: an SD_RES_* or a negative errno */
static void api_sd_error(struct http_request *req, int ret)
{
	if (ret < 0) {
		api_error(req, SERVICE_UNAVAILABLE, strerror(-ret));
		return;
	}
	switch (ret) {
	case SD_RES_NO_VDI:
	case SD_RES_NO_OBJ:
	case SD_RES_NO_TAG:
		api_error(req, NOT_FOUND, sd_strerror(ret));
		break;
	case SD_RES_WAIT_FOR_FORMAT:
	case SD_RES_WAIT_FOR_JOIN:
	case SD_RES_SHUTDOWN:
	case SD_RES_KILLED:
		api_error(req, SERVICE_UNAVAILABLE, sd_strerror(ret));
		break;
	default:
		api_error(req, INTERNAL_SERVER_ERROR, sd_strerror(ret));
		break;
	}
}

static void json_add_u32(struct json_object *obj, const char *name,
			 uint32_t val)
{
	json_object_object_add(obj, name, json_object_new_int64(val));
}

static void json_add_time(struct json_object *obj, const char *name,
			  time_t sec)
{
	struct tm tm;
	char buf[128];

	localtime_r(&sec, &tm);
	strftime(buf, sizeof(buf), TIME_FORMAT, &tm);
	JSON_ADD_STRING(obj, name, buf);
}

static void json_add_uuid(struct json_object *obj, const char *name,
			  const void *bytes)
{
	char str[UUID_STR_LEN];
	uuid_t uuid;

	memcpy(uuid, bytes, sizeof(uuid));
	if (uuid_is_null(uuid))
		return;
	uuid_unparse(uuid, str);
	JSON_ADD_STRING(obj, name, str);
}

/* Sheepdog requests */

/* Execute 'hdr' on the node 'nid', which may be this one */
static int api_exec(const struct node_id *nid, struct sd_req *hdr, void *buf)
{
	if (node_id_cmp(nid, &sys->this_node.nid) == 0)
		return exec_local_req(hdr, buf);
	return sheep_exec_req(nid, hdr, buf);
}

/* The nodes of the cluster; returns their number, or an SD_RES_* < 0 */
static int api_get_nodes(struct sd_node **nodes)
{
	size_t len = sizeof(struct sd_node) * SD_MAX_NODES;
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	int ret;

	*nodes = xzalloc(len);
	sd_init_req(&hdr, SD_OP_GET_NODE_LIST);
	hdr.data_length = len;
	ret = exec_local_req(&hdr, *nodes);
	if (ret != SD_RES_SUCCESS) {
		free(*nodes);
		*nodes = NULL;
		return -ret;
	}
	return rsp->data_length / sizeof(struct sd_node);
}

static void node_id_to_json(const struct sd_node *n, int id,
			    struct json_object *obj)
{
	JSON_ADD_INT(obj, "id", id);
	JSON_ADD_STRING(obj, "nid", node_to_str(n));
}

/*
 * Look up the node in the path segment 'str', its index in the node list;
 * replies with an error and returns NULL if there is none.
 */
static struct sd_node *api_lookup_node(struct http_request *req,
				       const char *str, struct sd_node **nodes,
				       int *id)
{
	char *end;
	unsigned long idx;
	int nr;

	nr = api_get_nodes(nodes);
	if (nr < 0) {
		api_sd_error(req, -nr);
		return NULL;
	}
	idx = strtoul(str, &end, 10);
	if (*str == '\0' || *end != '\0' || idx >= (unsigned long)nr) {
		free(*nodes);
		*nodes = NULL;
		api_error(req, NOT_FOUND, "No such node");
		return NULL;
	}
	*id = idx;
	return &(*nodes)[idx];
}

/*
 * Call 'fn' for each live VDI: the ACL VDIs if 'acl', the others otherwise.
 * With 'full', the inode is read with the VDI index, else just the header.
 */
typedef void (*api_vdi_fn)(struct sd_inode *inode, void *data);

static int api_parse_vdis(bool acl, bool full, api_vdi_fn fn, void *data)
{
	size_t bitmap_len = BITS_TO_LONGS(SD_NR_VDIS) * sizeof(long);
	unsigned long *inuse = xzalloc(bitmap_len);
	unsigned long *deleted = xzalloc(bitmap_len);
	struct sd_inode *inode = xmalloc(sizeof(*inode));
	struct sd_req hdr;
	unsigned long nr;
	int ret;

	sd_init_req(&hdr, SD_OP_READ_VDIS);
	hdr.data_length = bitmap_len;
	ret = exec_local_req(&hdr, inuse);
	if (ret != SD_RES_SUCCESS)
		goto out;
	sd_init_req(&hdr, SD_OP_READ_DEL_VDIS);
	hdr.data_length = bitmap_len;
	ret = exec_local_req(&hdr, deleted);
	if (ret != SD_RES_SUCCESS)
		goto out;

	FOR_EACH_BIT(nr, inuse, SD_NR_VDIS) {
		uint64_t oid = vid_to_vdi_oid(nr);

		if (test_bit(nr, deleted))
			continue;
		/* a B-tree inode needs the sd_index_header, too */
		if (sd_read_object(oid, (char *)inode, SD_INODE_HEADER_SIZE +
				   sizeof(struct sd_index_header), 0) !=
		    SD_RES_SUCCESS) {
			sd_err("failed to read the inode of VDI %lx", nr);
			continue;
		}
		if (inode->header.name[0] == '\0' ||
		    vdi_is_acl(&inode->header) != acl)
			continue;
		if (full &&
		    sd_read_object(oid, (char *)inode + SD_INODE_HEADER_SIZE,
				   sd_inode_get_meta_size(inode,
							  sizeof(*inode)),
				   SD_INODE_HEADER_SIZE) != SD_RES_SUCCESS) {
			sd_err("failed to read the index of VDI %lx", nr);
			continue;
		}
		fn(inode, data);
	}
out:
	free(inode);
	free(deleted);
	free(inuse);
	return ret;
}

static bool inode_is_clone(const struct sd_inode_header *h)
{
	return h->snap_id == 1 && h->parent_vdi_id != 0;
}

/* Look up the working VDI 'name' in any ACL */
static int api_lookup_vdi(const char *name, uint32_t *vid)
{
	char buf[SD_MAX_VDI_LEN + SD_MAX_VDI_TAG_LEN] = {};
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	int ret;

	pstrcpy(buf, SD_MAX_VDI_LEN, name);
	sd_init_req(&hdr, SD_OP_GET_VDI_INFO);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(buf);
	hdr.vdi.acl = LOCK_TYPE_ANY;
	ret = exec_local_req(&hdr, buf);
	if (ret == SD_RES_SUCCESS)
		*vid = rsp->vdi.vdi_id;
	return ret;
}

static const char *shared_lock_state_str(uint32_t state)
{
	switch (state) {
	case SHARED_LOCK_STATE_MODIFIED:
		return "modified";
	case SHARED_LOCK_STATE_SHARED:
		return "shared";
	case SHARED_LOCK_STATE_INVALIDATED:
		return "invalidated";
	default:
		return NULL;
	}
}

/* Nodes */

static void api_get_node_list(struct http_request *req, char **segs)
{
	struct json_object *arr;
	struct sd_node *nodes;
	int nr = api_get_nodes(&nodes);

	if (nr < 0) {
		api_sd_error(req, -nr);
		return;
	}
	arr = json_object_new_array();
	for (int i = 0; i < nr; i++) {
		struct json_object *obj = json_object_new_object();

		JSON_ADD_INT(obj, "id", i);
		node_to_json(&nodes[i], obj);
		json_object_array_add(arr, obj);
	}
	free(nodes);
	api_reply(req, OK, arr);
}

static void add_vdi_size(struct sd_inode *inode, void *data)
{
	uint64_t *total = data;

	if (!vdi_is_snapshot(&inode->header))
		*total += inode->header.vdi_size;
}

static void json_add_usage(struct json_object *obj, uint64_t size,
			   uint64_t free)
{
	uint64_t used = size - free;

	JSON_ADD_UINT64(obj, "size", size);
	JSON_ADD_UINT64(obj, "used", used);
	JSON_ADD_UINT64(obj, "free", free);
	JSON_ADD_DOUBLE(obj, "ratio", size ? (double)used * 100 / size : 0);
}

static void api_get_node_info(struct http_request *req, char **segs)
{
	struct json_object *obj, *arr, *total;
	uint64_t total_size = 0, total_free = 0, vdi_size = 0;
	struct sd_node *nodes;
	int nr = api_get_nodes(&nodes), ret;

	if (nr < 0) {
		api_sd_error(req, -nr);
		return;
	}
	arr = json_object_new_array();
	for (int i = 0; i < nr; i++) {
		struct json_object *node_obj = json_object_new_object();
		struct sd_req hdr;
		struct sd_rsp *rsp = (struct sd_rsp *)&hdr;

		node_id_to_json(&nodes[i], i, node_obj);
		sd_init_req(&hdr, SD_OP_STAT_SHEEP);
		ret = api_exec(&nodes[i].nid, &hdr, NULL);
		if (ret == SD_RES_SUCCESS) {
			json_add_usage(node_obj, rsp->node.store_size,
				       rsp->node.store_free);
			total_size += rsp->node.store_size;
			total_free += rsp->node.store_free;
		} else
			JSON_ADD_STRING(node_obj, "error", ret < 0 ?
					strerror(-ret) : sd_strerror(ret));
		json_object_array_add(arr, node_obj);
	}
	free(nodes);

	ret = api_parse_vdis(false, false, add_vdi_size, &vdi_size);
	if (ret != SD_RES_SUCCESS) {
		json_object_put(arr);
		api_sd_error(req, ret);
		return;
	}
	obj = json_object_new_object();
	json_object_object_add(obj, "nodes", arr);
	total = json_object_new_object();
	json_add_usage(total, total_size, total_free);
	json_object_object_add(obj, "total", total);
	JSON_ADD_UINT64(obj, "vdi_size", vdi_size);
	api_reply(req, OK, obj);
}

static void api_get_node_recovery(struct http_request *req, char **segs)
{
	struct json_object *arr;
	struct sd_node *nodes;
	int nr = api_get_nodes(&nodes);

	if (nr < 0) {
		api_sd_error(req, -nr);
		return;
	}
	arr = json_object_new_array();
	for (int i = 0; i < nr; i++) {
		struct json_object *obj = json_object_new_object();
		struct recovery_state state = {};
		struct sd_req hdr;
		int ret;

		node_id_to_json(&nodes[i], i, obj);
		sd_init_req(&hdr, SD_OP_STAT_RECOVERY);
		hdr.data_length = sizeof(state);
		ret = api_exec(&nodes[i].nid, &hdr, &state);
		if (ret == SD_RES_SUCCESS) {
			JSON_ADD_BOOL(obj, "in_recovery", state.in_recovery);
			JSON_ADD_UINT64(obj, "nr_finished", state.nr_finished);
			JSON_ADD_UINT64(obj, "nr_total", state.nr_total);
		} else
			JSON_ADD_STRING(obj, "error", ret < 0 ?
					strerror(-ret) : sd_strerror(ret));
		json_object_array_add(arr, obj);
	}
	free(nodes);
	api_reply(req, OK, arr);
}

static void api_get_node_md(struct http_request *req, char **segs)
{
	struct json_object *obj, *arr;
	struct sd_md_info *info;
	struct sd_node *nodes, *n;
	struct sd_req hdr;
	int id, ret;

	n = api_lookup_node(req, segs[1], &nodes, &id);
	if (!n)
		return;
	info = xzalloc(sizeof(*info));
	sd_init_req(&hdr, SD_OP_MD_INFO);
	hdr.data_length = sizeof(*info);
	ret = api_exec(&n->nid, &hdr, info);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		goto out;
	}
	obj = json_object_new_object();
	node_id_to_json(n, id, obj);
	arr = json_object_new_array();
	for (int i = 0; i < info->nr; i++) {
		struct json_object *disk = json_object_new_object();

		JSON_ADD_INT(disk, "idx", info->disk[i].idx);
		JSON_ADD_STRING(disk, "path", info->disk[i].path);
		json_add_usage(disk, info->disk[i].free + info->disk[i].used,
			       info->disk[i].free);
		json_object_array_add(arr, disk);
	}
	json_object_object_add(obj, "disks", arr);
	api_reply(req, OK, obj);
out:
	free(info);
	free(nodes);
}

static void json_add_loglevel(struct json_object *obj, int level)
{
	JSON_ADD_INT(obj, "level", level);
	if (level >= 0 && level < (int)ARRAY_SIZE(api_loglevels))
		JSON_ADD_STRING(obj, "name", api_loglevels[level]);
}

static void api_get_node_loglevel(struct http_request *req, char **segs)
{
	struct json_object *obj;
	struct sd_node *nodes, *n;
	struct sd_req hdr;
	int32_t level = -1;
	int id, ret;

	n = api_lookup_node(req, segs[1], &nodes, &id);
	if (!n)
		return;
	sd_init_req(&hdr, SD_OP_GET_LOGLEVEL);
	hdr.data_length = sizeof(level);
	ret = api_exec(&n->nid, &hdr, &level);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		goto out;
	}
	obj = json_object_new_object();
	node_id_to_json(n, id, obj);
	json_add_loglevel(obj, level);
	api_reply(req, OK, obj);
out:
	free(nodes);
}

static struct json_object *stat_to_json(uint64_t active, uint64_t total,
					uint64_t read, uint64_t write,
					uint64_t remove, uint64_t flush,
					uint64_t rx, uint64_t tx)
{
	struct json_object *obj = json_object_new_object();

	JSON_ADD_UINT64(obj, "active", active);
	JSON_ADD_UINT64(obj, "total", total);
	JSON_ADD_UINT64(obj, "read", read);
	JSON_ADD_UINT64(obj, "write", write);
	JSON_ADD_UINT64(obj, "remove", remove);
	JSON_ADD_UINT64(obj, "flush", flush);
	JSON_ADD_UINT64(obj, "rx", rx);
	JSON_ADD_UINT64(obj, "tx", tx);
	return obj;
}

static void api_get_node_stat(struct http_request *req, char **segs)
{
	struct json_object *obj;
	struct sd_node *nodes, *n;
	struct sd_stat st = {};
	struct sd_req hdr;
	int id, ret;

	n = api_lookup_node(req, segs[1], &nodes, &id);
	if (!n)
		return;
	sd_init_req(&hdr, SD_OP_STAT);
	hdr.data_length = sizeof(st);
	ret = api_exec(&n->nid, &hdr, &st);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		goto out;
	}
	obj = json_object_new_object();
	node_id_to_json(n, id, obj);
	json_object_object_add(obj, "gateway",
		stat_to_json(st.r.gway_active_nr, st.r.gway_total_nr,
			     st.r.gway_total_read_nr, st.r.gway_total_write_nr,
			     st.r.gway_total_remove_nr,
			     st.r.gway_total_flush_nr, st.r.gway_total_rx,
			     st.r.gway_total_tx));
	json_object_object_add(obj, "peer",
		stat_to_json(st.r.peer_active_nr, st.r.peer_total_nr,
			     st.r.peer_total_read_nr, st.r.peer_total_write_nr,
			     st.r.peer_total_remove_nr, 0, st.r.peer_total_rx,
			     st.r.peer_total_tx));
	api_reply(req, OK, obj);
out:
	free(nodes);
}

static void api_get_node_throttle(struct http_request *req, char **segs)
{
	struct json_object *obj;
	struct recovery_throttling rthrottle = {};
	struct sd_node *nodes, *n;
	struct sd_req hdr;
	int id, ret;

	n = api_lookup_node(req, segs[1], &nodes, &id);
	if (!n)
		return;
	sd_init_req(&hdr, SD_OP_GET_RECOVERY);
	hdr.data_length = sizeof(rthrottle);
	ret = api_exec(&n->nid, &hdr, &rthrottle);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		goto out;
	}
	obj = json_object_new_object();
	node_id_to_json(n, id, obj);
	JSON_ADD_BOOL(obj, "throttling", rthrottle.throttling);
	json_add_u32(obj, "max_exec_count", rthrottle.max_exec_count);
	JSON_ADD_UINT64(obj, "queue_work_interval",
			rthrottle.queue_work_interval);
	api_reply(req, OK, obj);
out:
	free(nodes);
}

static void api_get_loglevels(struct http_request *req, char **segs)
{
	struct json_object *arr = json_object_new_array();

	for (int i = 0; i < (int)ARRAY_SIZE(api_loglevels); i++) {
		struct json_object *obj = json_object_new_object();

		json_add_loglevel(obj, i);
		json_object_array_add(arr, obj);
	}
	api_reply(req, OK, arr);
}

/* Cluster */

static void epoch_nodes_to_json(struct json_object *obj,
				const struct epoch_log *log, uint16_t flags)
{
	struct json_object *arr = json_object_new_array();
	int nr_nodes = 0, nr_gateways = 0;

	for (uint32_t i = 0; i < log->nr_nodes; i++) {
		const struct sd_node *n = &log->nodes[i];
		struct json_object *node = json_object_new_object();

		JSON_ADD_STRING(node, "nid", addr_to_str(n->nid.addr,
							 n->nid.port));
		JSON_ADD_INT(node, "nr_vnodes", n->nr_vnodes);
#ifdef HAVE_DISKVNODES
		if (flags & SD_CLUSTER_FLAG_DISKMODE) {
			int nr_disks = 0;

			while (nr_disks < DISK_MAX &&
			       n->disks[nr_disks].disk_id)
				nr_disks++;
			JSON_ADD_INT(node, "nr_disks", nr_disks);
		}
#endif
		json_object_array_add(arr, node);
		if (n->nr_vnodes)
			nr_nodes++;
		else
			nr_gateways++;
	}
	JSON_ADD_INT(obj, "nr_nodes", nr_nodes);
	JSON_ADD_INT(obj, "nr_gateways", nr_gateways);
	json_object_object_add(obj, "nodes", arr);
}

static void api_get_cluster(struct http_request *req, char **segs)
{
	struct json_object *obj, *arr;
	struct sd_node *nodes;
	struct epoch_log *logs;
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	uint32_t nodes_nr, epoch = sys_epoch() ? : 1;
	size_t stride, len;
	int nr, ret;

	nr = api_get_nodes(&nodes);
	if (nr < 0) {
		api_sd_error(req, -nr);
		return;
	}
	free(nodes);
	nodes_nr = nr ? : 1;
	stride = sizeof(struct epoch_log) + nodes_nr * sizeof(struct sd_node);
	len = epoch * stride;
	logs = xzalloc(len);
retry:
	sd_init_req(&hdr, SD_OP_STAT_CLUSTER);
	hdr.data_length = len;
	hdr.cluster.nodes_nr = nodes_nr;
	ret = exec_local_req(&hdr, logs);
	if (ret == SD_RES_BUFFER_SMALL) {
		if (rsp->cluster.nr_nodes > nodes_nr)
			nodes_nr = rsp->cluster.nr_nodes;
		else
			nodes_nr *= 2;
		stride = sizeof(struct epoch_log) +
			nodes_nr * sizeof(struct sd_node);
		epoch = sys_epoch() ? : 1;
		len = epoch * stride;
		logs = xrealloc(logs, len);
		memset(logs, 0, len);
		goto retry;
	}

	obj = json_object_new_object();
	JSON_ADD_STRING(obj, "status", ret == SD_RES_SUCCESS ? "running" :
			sd_strerror(ret));
	if (rsp->data_length == 0)
		goto reply;
	/* the cluster-wide values are in the latest epoch, the first one */
	if (ret == SD_RES_SUCCESS) {
		struct json_object *store = json_object_new_object();
		const char *driver = logs->drv_name;

		JSON_ADD_BOOL(obj, "auto_recovery", !logs->disable_recovery);
		if (logs->flags & SD_CLUSTER_FLAG_STORE_UUID) {
			json_add_uuid(obj, "uuid", logs->drv_name);
			driver = logs->drv_name[7] == 'e' ? "tree" : "plain";
		}
		JSON_ADD_STRING(store, "driver", driver);
		if (logs->copy_policy) {
			char policy[16];
			int d, p;

			ec_policy_to_dp(logs->copy_policy, &d, &p);
			snprintf(policy, sizeof(policy), "%d:%d", d, p);
			JSON_ADD_STRING(store, "redundancy_policy", policy);
		} else
			JSON_ADD_INT(store, "nr_copies", logs->nr_copies);
		json_object_object_add(obj, "store", store);
	}
	JSON_ADD_STRING(obj, "vnode_strategy",
			logs->flags & SD_CLUSTER_FLAG_AUTO_VNODES ?
			"auto" : "fixed");
	JSON_ADD_STRING(obj, "vnode_mode",
			logs->flags & SD_CLUSTER_FLAG_DISKMODE ?
			"disk" : "node");
	JSON_ADD_BOOL(obj, "locking", logs->flags & SD_CLUSTER_FLAG_USE_LOCK);
	json_add_time(obj, "creation_time", logs->ctime >> 32);

	arr = json_object_new_array();
	for (size_t off = 0; off + stride <= rsp->data_length; off += stride) {
		const struct epoch_log *log =
			(const struct epoch_log *)((char *)logs + off);
		struct json_object *log_obj = json_object_new_object();

		json_add_time(log_obj, "time", log->time);
		json_add_u32(log_obj, "epoch", log->epoch);
		epoch_nodes_to_json(log_obj, log, logs->flags);
		json_object_array_add(arr, log_obj);
	}
	json_object_object_add(obj, "logs", arr);
reply:
	free(logs);
	api_reply(req, OK, obj);
}

/* VDIs */

/*
 * The VDI holding the users of the admin API isn't one of the cluster's: the
 * VDI requests don't list or change it.  VDI names are unique across the
 * ACLs, so the name is enough.
 */
static bool api_vdi_is_internal(const char *name)
{
	return !strcmp(name, SD_USERS_VDI);
}

struct vdi_list_data {
	struct json_object *arr;
	const char *name;
	uint64_t total;
};

static void vdi_list_cb(struct sd_inode *inode, void *data)
{
	struct vdi_list_data *d = data;
	const struct sd_inode_header *h = &inode->header;
	uint64_t object_size = UINT64_C(1) << h->block_size_shift;
	uint64_t my_objs = 0, cow_objs = 0;
	struct json_object *obj;

	if (api_vdi_is_internal(h->name) ||
	    (d->name && strcmp(h->name, d->name)))
		return;
	sd_inode_stat(inode, &my_objs, &cow_objs);

	obj = json_object_new_object();
	JSON_ADD_STRING(obj, "name", h->name);
	json_add_u32(obj, "vdi_id", h->vdi_id);
	if (h->acl_id)
		json_add_u32(obj, "acl_id", h->acl_id);
	json_add_uuid(obj, "uuid", &h->uuid);
	JSON_ADD_UINT64(obj, "vdi_size", h->vdi_size);
	if (vdi_is_snapshot(h))
		json_add_u32(obj, "snapid", h->snap_id);
	JSON_ADD_UINT64(obj, "object_size", my_objs * object_size);
	JSON_ADD_UINT64(obj, "cow_size", cow_objs * object_size);
	json_add_time(obj, "create_time", h->create_time >> 32);
	JSON_ADD_BOOL(obj, "is_snapshot", vdi_is_snapshot(h));
	JSON_ADD_BOOL(obj, "is_clone", inode_is_clone(h));
	if (h->copy_policy) {
		char policy[16];
		int dp, pp;

		ec_policy_to_dp(h->copy_policy, &dp, &pp);
		snprintf(policy, sizeof(policy), "%d:%d", dp, pp);
		JSON_ADD_STRING(obj, "redundancy_scheme", policy);
	} else
		JSON_ADD_INT(obj, "nr_copies", h->nr_copies);
	if (h->tag[0])
		JSON_ADD_STRING(obj, "tag", h->tag);
	JSON_ADD_INT(obj, "block_size_shift", h->block_size_shift);
	json_object_array_add(d->arr, obj);
}

static void api_get_vdis(struct http_request *req, char **segs)
{
	struct vdi_list_data d = {
		.arr = json_object_new_array(),
		.name = segs[1],
	};
	int ret;

	ret = api_parse_vdis(false, true, vdi_list_cb, &d);
	if (ret != SD_RES_SUCCESS) {
		json_object_put(d.arr);
		api_sd_error(req, ret);
	} else if (d.name && json_object_array_length(d.arr) == 0) {
		json_object_put(d.arr);
		api_error(req, NOT_FOUND, "No such VDI");
	} else
		api_reply(req, OK, d.arr);
}

/* Look up the children array of 'parent_vid' in the tree 'arr' */
static struct json_object *tree_children(struct json_object *arr,
					 uint32_t parent_vid)
{
	for (size_t i = 0; i < json_object_array_length(arr); i++) {
		struct json_object *node = json_object_array_get_idx(arr, i);
		struct json_object *vid, *children, *found;

		if (!json_object_object_get_ex(node, "vdi_id", &vid) ||
		    !json_object_object_get_ex(node, "children", &children))
			continue;
		if ((uint32_t)json_object_get_int64(vid) == parent_vid)
			return children;
		found = tree_children(children, parent_vid);
		if (found)
			return found;
	}
	return NULL;
}

static void vdi_tree_cb(struct sd_inode *inode, void *data)
{
	struct json_object *tree = data, *obj, *parent;
	const struct sd_inode_header *h = &inode->header;

	if (api_vdi_is_internal(h->name))
		return;
	obj = json_object_new_object();
	JSON_ADD_STRING(obj, "name", h->name);
	json_add_u32(obj, "vdi_id", h->vdi_id);
	if (h->acl_id)
		json_add_u32(obj, "acl_id", h->acl_id);
	if (vdi_is_snapshot(h)) {
		json_add_u32(obj, "snapid", h->snap_id);
		json_add_time(obj, "create_time", h->create_time >> 32);
	}
	if (h->tag[0])
		JSON_ADD_STRING(obj, "tag", h->tag);
	json_object_object_add(obj, "children", json_object_new_array());

	parent = h->parent_vdi_id ? tree_children(tree, h->parent_vdi_id) :
		NULL;
	json_object_array_add(parent ? : tree, obj);
}

static void api_get_vdi_tree(struct http_request *req, char **segs)
{
	struct json_object *tree = json_object_new_array();
	int ret;

	ret = api_parse_vdis(false, false, vdi_tree_cb, tree);
	if (ret != SD_RES_SUCCESS) {
		json_object_put(tree);
		api_sd_error(req, ret);
	} else
		api_reply(req, OK, tree);
}

static void api_get_vdi_attr(struct http_request *req, char **segs)
{
	struct sheepdog_vdi_attr *vattr = xzalloc(sizeof(*vattr));
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	uint64_t oid;
	int ret;

	pstrcpy(vattr->name, sizeof(vattr->name), segs[1]);
	pstrcpy(vattr->key, sizeof(vattr->key), segs[3]);
	sd_init_req(&hdr, SD_OP_GET_VDI_ATTR);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = SD_ATTR_OBJ_SIZE;
	hdr.vdi.acl = LOCK_TYPE_ANY;
	ret = exec_local_req(&hdr, vattr);
	if (ret != SD_RES_SUCCESS) {
		if (ret == SD_RES_NO_OBJ)
			api_error(req, NOT_FOUND, "No such attribute");
		else if (ret == SD_RES_NO_VDI)
			api_error(req, NOT_FOUND, "No such VDI");
		else
			api_sd_error(req, ret);
		goto out;
	}
	oid = vid_to_attr_oid(rsp->vdi.vdi_id, rsp->vdi.attr_id);
	ret = sd_read_object(oid, (char *)vattr, SD_ATTR_OBJ_SIZE, 0);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		goto out;
	}
	api_reply_buf(req, OK, "application/octet-stream", vattr->value,
		      MIN(vattr->value_len, sizeof(vattr->value)));
out:
	free(vattr);
}

/* The lock states of 'vid' (any type) as a JSON array */
static int vdi_lock_states(uint32_t vid, struct json_object **arr)
{
	size_t len = 16 * sizeof(struct vdi_lock_state);
	struct vdi_lock_state *vls = NULL;
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	int ret;

	do {
		free(vls);
		vls = xzalloc(len);
		sd_init_req(&hdr, SD_OP_GET_VDI_LOCK_STATE);
		hdr.data_length = len;
		hdr.vdi_lock.vid = vid;
		hdr.vdi_lock.acl = LOCK_TYPE_ANY;
		hdr.vdi_lock.index = UINT32_MAX;
		ret = exec_local_req(&hdr, vls);
		len *= 2;
	} while (ret == SD_RES_BUFFER_SMALL);
	if (ret != SD_RES_SUCCESS)
		goto out;

	*arr = json_object_new_array();
	for (size_t i = 0; i < rsp->data_length / sizeof(*vls); i++) {
		struct json_object *obj = json_object_new_object();
		const char *state = shared_lock_state_str(vls[i].state);

		json_add_u32(obj, "vid", vls[i].vid);
		switch (vls[i].acl) {
		case LOCK_TYPE_NORMAL:
			JSON_ADD_STRING(obj, "type", "normal");
			break;
		case LOCK_TYPE_SHARED:
			JSON_ADD_STRING(obj, "type", "shared");
			break;
		default:
			JSON_ADD_STRING(obj, "type", "acl");
			json_add_u32(obj, "acl", vls[i].acl);
			break;
		}
		json_add_u32(obj, "count", vls[i].count);
		json_add_u32(obj, "index", vls[i].index);
		if (vls[i].owner[0])
			JSON_ADD_STRING(obj, "owner", vls[i].owner);
		JSON_ADD_STRING(obj, "sender",
				node_id_to_str(&vls[i].sender, false));
		if (state)
			JSON_ADD_STRING(obj, "state", state);
		json_object_array_add(*arr, obj);
	}
out:
	free(vls);
	return ret;
}

static void api_get_vdi_locks(struct http_request *req, char **segs)
{
	struct json_object *arr;
	uint32_t vid;
	int ret;

	ret = api_lookup_vdi(segs[1], &vid);
	if (ret == SD_RES_SUCCESS)
		ret = vdi_lock_states(vid, &arr);
	if (ret != SD_RES_SUCCESS)
		api_sd_error(req, ret);
	else
		api_reply(req, OK, arr);
}

struct lock_list_data {
	struct json_object *arr;
	struct vdi_state *states;
	int nr;
};

static int vdi_state_cmp(const void *a, const void *b)
{
	const struct vdi_state *x = a, *y = b;

	return x->vid < y->vid ? -1 : x->vid > y->vid;
}

static void lock_list_cb(struct sd_inode *inode, void *data)
{
	struct lock_list_data *d = data;
	const struct sd_inode_header *h = &inode->header;
	struct vdi_state key = { .vid = h->vdi_id }, *vs;
	struct json_object *obj, *lock;

	vs = bsearch(&key, d->states, d->nr, sizeof(key), vdi_state_cmp);
	if (!vs || vs->lock_state == LOCK_STATE_UNLOCKED)
		return;

	obj = json_object_new_object();
	JSON_ADD_STRING(obj, "name", h->name);
	json_add_u32(obj, "vdi_id", h->vdi_id);
	if (vs->acl)
		json_add_u32(obj, "acl_id", vs->acl);
	if (vdi_is_snapshot(h))
		json_add_u32(obj, "snapid", h->snap_id);
	if (h->tag[0])
		JSON_ADD_STRING(obj, "tag", h->tag);
	if (vs->lock_state == LOCK_STATE_LOCKED) {
		JSON_ADD_STRING(obj, "type", "normal");
		lock = json_object_new_object();
		JSON_ADD_STRING(lock, "holder",
				node_id_to_str(&vs->lock_owner, false));
		json_object_object_add(obj, "holder", lock);
	} else {
		JSON_ADD_STRING(obj, "type", "shared");
		lock = json_object_new_array();
		for (uint32_t j = 0; j < vs->nr_participants; j++) {
			uint32_t count = vs->participants_state[j] >> 8;
			const char *state = shared_lock_state_str(
				vs->participants_state[j] & 0xF);
			struct json_object *holder;

			if (!count || !state)
				continue;
			holder = json_object_new_object();
			JSON_ADD_STRING(holder, "holder",
				node_id_to_str(&vs->participants[j], false));
			JSON_ADD_STRING(holder, "state", state);
			json_add_u32(holder, "count", count);
			json_object_array_add(lock, holder);
		}
		json_object_object_add(obj, "holders", lock);
	}
	json_object_array_add(d->arr, obj);
}

static void api_get_locks(struct http_request *req, char **segs)
{
	size_t len = 512 * sizeof(struct vdi_state);
	struct lock_list_data d = {};
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	int ret;

	do {
		free(d.states);
		d.states = xzalloc(len);
		sd_init_req(&hdr, SD_OP_GET_VDI_COPIES);
		hdr.data_length = len;
		ret = exec_local_req(&hdr, d.states);
		len *= 2;
	} while (ret == SD_RES_BUFFER_SMALL);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		goto out;
	}
	d.nr = rsp->data_length / sizeof(struct vdi_state);
	qsort(d.states, d.nr, sizeof(struct vdi_state), vdi_state_cmp);

	d.arr = json_object_new_array();
	ret = api_parse_vdis(false, false, lock_list_cb, &d);
	if (ret != SD_RES_SUCCESS) {
		json_object_put(d.arr);
		api_sd_error(req, ret);
	} else
		api_reply(req, OK, d.arr);
out:
	free(d.states);
}

/* ACLs */

static struct json_object *acl_vdi_to_json(const struct sd_inode_header *h)
{
	struct json_object *obj = json_object_new_object();

	JSON_ADD_STRING(obj, "name", h->name);
	json_add_u32(obj, "vdi_id", h->vdi_id);
	json_add_uuid(obj, "uuid", &h->uuid);
	JSON_ADD_UINT64(obj, "vdi_size", h->vdi_size);
	json_add_time(obj, "create_time", h->create_time >> 32);
	JSON_ADD_UINT64(obj, "vdi_epoch", h->vdi_epoch);
	if (h->tag[0])
		JSON_ADD_STRING(obj, "tag", h->tag);
	return obj;
}

struct acl_list_data {
	struct json_object *arr;
	const char *name;
};

static void acl_list_cb(struct sd_inode *inode, void *data)
{
	struct acl_list_data *d = data;
	const struct sd_inode_header *h = &inode->header;
	struct sd_inode_header *vh;
	struct json_object *obj, *vdis, *members;

	if (d->name && strcmp(h->name, d->name))
		return;

	obj = acl_vdi_to_json(h);
	JSON_ADD_BOOL(obj, "deny", acl_denies_all(h));

	/* the VDIs of the ACL, by NSID: empty slots keep the NSIDs in place */
	vdis = json_object_new_array();
	vh = xmalloc(SD_INODE_HEADER_SIZE);
	for (uint32_t j = 0; j < h->max_data_id_nr; j++) {
		uint32_t vid = inode->data_vdi_id[j];
		struct json_object *vdi;

		if (vid && sd_read_object(vid_to_vdi_oid(vid), (char *)vh,
					  SD_INODE_HEADER_SIZE, 0) ==
		    SD_RES_SUCCESS && vh->name[0] && vh->acl_id == h->vdi_id) {
			vdi = acl_vdi_to_json(vh);
			json_add_u32(vdi, "nsid", j + 1);
		} else
			vdi = json_object_new_object();
		json_object_array_add(vdis, vdi);
	}
	free(vh);
	json_object_object_add(obj, "vdis", vdis);

	members = json_object_new_array();
	for (size_t j = 0; j + SD_MAX_VDI_LEN <= sizeof(h->metadata);
	     j += SD_MAX_VDI_LEN) {
		char member[SD_MAX_VDI_LEN + 1];

		pstrcpy(member, sizeof(member), (char *)&h->metadata[j]);
		if (member[0])
			json_object_array_add(members,
					      json_object_new_string(member));
	}
	json_object_object_add(obj, "members", members);
	json_object_array_add(d->arr, obj);
}

static void api_get_acls(struct http_request *req, char **segs)
{
	struct acl_list_data d = {
		.arr = json_object_new_array(),
		.name = segs[1],
	};
	int ret;

	ret = api_parse_vdis(true, true, acl_list_cb, &d);
	if (ret != SD_RES_SUCCESS) {
		json_object_put(d.arr);
		api_sd_error(req, ret);
	} else if (d.name) {
		if (json_object_array_length(d.arr) == 0)
			api_error(req, NOT_FOUND, "No such ACL");
		else
			api_reply(req, OK, json_object_get(
				json_object_array_get_idx(d.arr, 0)));
		json_object_put(d.arr);
	} else
		api_reply(req, OK, d.arr);
}

static void api_get_acl_owners(struct http_request *req, char **segs)
{
	struct sd_inode_header *h = xmalloc(SD_INODE_HEADER_SIZE);
	struct json_object *arr;
	uint32_t vid;
	int ret;

	ret = api_lookup_vdi(segs[1], &vid);
	if (ret == SD_RES_SUCCESS)
		ret = sd_read_object(vid_to_vdi_oid(vid), (char *)h,
				     SD_INODE_HEADER_SIZE, 0);
	if (ret == SD_RES_SUCCESS && !vdi_is_acl(h)) {
		api_error(req, NOT_FOUND, "No such ACL");
		goto out;
	}
	if (ret == SD_RES_SUCCESS)
		ret = vdi_lock_states(vid, &arr);
	if (ret != SD_RES_SUCCESS)
		api_sd_error(req, ret);
	else
		api_reply(req, OK, arr);
out:
	free(h);
}

/*
 * Write requests: the parameters are the members of a JSON object in the
 * body.  Where dog asks for a confirmation, the request needs "force": true.
 */

/* a VDI attribute value of 64K, escaped */
#define API_MAX_BODY (512 * 1024)

__printf(3, 4)
static void api_errorf(struct http_request *req, enum http_status status,
		       const char *fmt, ...)
{
	char msg[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	api_error(req, status, msg);
}

/* Refuse a change of the VDI 'name' if it holds the users of the API */
static bool api_refuse_internal_vdi(struct http_request *req,
				    const char *name)
{
	if (!api_vdi_is_internal(name))
		return false;
	api_errorf(req, CONFLICT, "'%s' holds the users, see 'dog cluster "
		   "user'", name);
	return true;
}

/* The body of 'req' as a JSON object; replies and returns NULL on errors */
static struct json_object *api_read_body(struct http_request *req)
{
	struct json_object *body;
	char *buf;
	int len;

	if (req->data_length == 0)
		return json_object_new_object();
	if (req->data_length > API_MAX_BODY) {
		api_error(req, BAD_REQUEST, "The request body is too large");
		return NULL;
	}
	buf = xmalloc(req->data_length + 1);
	len = http_request_read(req, buf, req->data_length);
	if (len != (int)req->data_length) {
		free(buf);
		api_error(req, BAD_REQUEST, "The request body is truncated");
		return NULL;
	}
	buf[len] = '\0';
	body = json_tokener_parse(buf);
	free(buf);
	if (!body || !json_object_is_type(body, json_type_object)) {
		json_object_put(body);
		api_error(req, BAD_REQUEST,
			  "The request body is not a JSON object");
		return NULL;
	}
	return body;
}

/* Refuse the members of 'body' not in the NULL terminated 'names' */
static bool api_check_params(struct http_request *req,
			     struct json_object *body,
			     const char * const *names)
{
	json_object_object_foreach(body, key, val) {
		const char * const *n;

		(void)val;
		for (n = names; *n; n++)
			if (!strcmp(*n, key))
				break;
		if (!*n) {
			api_errorf(req, BAD_REQUEST, "Unknown parameter '%s'",
				   key);
			return false;
		}
	}
	return true;
}

/*
 * The member 'name' of 'body' in '*val', NULL if it is missing or null.
 * Replies and returns false if it is missing but 'required', or isn't of
 * the 'type'.
 */
static bool api_param(struct http_request *req, struct json_object *body,
		      const char *name, json_type type, bool required,
		      struct json_object **val)
{
	if (!json_object_object_get_ex(body, name, val) ||
	    json_object_is_type(*val, json_type_null)) {
		*val = NULL;
		if (!required)
			return true;
		api_errorf(req, BAD_REQUEST, "Missing parameter '%s'", name);
		return false;
	}
	if (!json_object_is_type(*val, type)) {
		api_errorf(req, BAD_REQUEST, "Parameter '%s' must be %s %s",
			   name, type == json_type_int ? "an" : "a",
			   type == json_type_int ? "integer" :
			   json_type_to_name(type));
		return false;
	}
	return true;
}

/* A boolean parameter, false if it is missing */
static bool api_param_bool(struct http_request *req, struct json_object *body,
			   const char *name, bool *val)
{
	struct json_object *obj;

	if (!api_param(req, body, name, json_type_boolean, false, &obj))
		return false;
	*val = obj ? json_object_get_boolean(obj) : false;
	return true;
}

/* An integer parameter in [min, max]; '*val' is left alone if it's missing */
static bool api_param_uint(struct http_request *req, struct json_object *body,
			   const char *name, bool required, uint64_t min,
			   uint64_t max, uint64_t *val)
{
	struct json_object *obj;
	int64_t v;

	if (!api_param(req, body, name, json_type_int, required, &obj))
		return false;
	if (!obj)
		return true;
	v = json_object_get_int64(obj);
	if (v < 0 || (uint64_t)v < min || (uint64_t)v > max) {
		api_errorf(req, BAD_REQUEST,
			   "Parameter '%s' must be between %"PRIu64" and %"
			   PRIu64, name, min, max);
		return false;
	}
	*val = v;
	return true;
}

/*
 * The redundancy 'copies': the number of copies, or "<data>:<parity>" for
 * erasure coding, like 'dog cluster format -c'.  0 if it's missing.
 */
static bool api_param_copies(struct http_request *req,
			     struct json_object *body, uint8_t *copies,
			     uint8_t *copy_policy)
{
	struct json_object *obj;
	unsigned int d, p;
	char c;

	*copies = 0;
	*copy_policy = 0;
	if (!json_object_object_get_ex(body, "copies", &obj) ||
	    json_object_is_type(obj, json_type_null))
		return true;
	if (json_object_is_type(obj, json_type_int)) {
		int64_t v = json_object_get_int64(obj);

		if (v >= 1 && v <= SD_MAX_COPIES) {
			*copies = v;
			return true;
		}
	} else if (json_object_is_type(obj, json_type_string) &&
		   sscanf(json_object_get_string(obj), "%u:%u%c",
			  &d, &p, &c) == 2 &&
		   (d == 2 || d == 4 || d == 8 || d == 16) &&
		   p >= 1 && p < SD_EC_MAX_STRIP) {
		/* 4 bits each, data / 2 as 16 doesn't fit */
		*copy_policy = ((d / 2) << 4) + p;
		*copies = d + p;
		return true;
	}
	api_errorf(req, BAD_REQUEST, "Parameter 'copies' must be a number of "
		   "copies (1 to %d) or \"<data>:<parity>\" with data 2, 4, 8 "
		   "or 16 and parity 1 to %d", SD_MAX_COPIES,
		   SD_EC_MAX_STRIP - 1);
	return false;
}

/* The error of a write request */
static void api_write_error(struct http_request *req, int ret)
{
	switch (ret) {
	case SD_RES_INVALID_PARMS:
		api_error(req, BAD_REQUEST, sd_strerror(ret));
		break;
	case SD_RES_GATEWAY_MODE:
	case SD_RES_INVALID_VNODES_STRATEGY:
	case SD_RES_NO_SUPPORT:
		api_error(req, CONFLICT, sd_strerror(ret));
		break;
	default:
		api_sd_error(req, ret);
		break;
	}
}

/* Execute the request without data 'opcode' on 'nid'; replies 204 */
static void api_exec_light(struct http_request *req,
			   const struct node_id *nid, int opcode)
{
	struct sd_req hdr;
	int ret;

	sd_init_req(&hdr, opcode);
	ret = api_exec(nid, &hdr, NULL);
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
}

/* Cluster */

static int api_nr_zones(const struct sd_node *nodes, int nr)
{
	int nr_zones = 0;

	for (int i = 0; i < nr; i++) {
		int j;

		if (!nodes[i].nr_vnodes)
			continue;
		for (j = 0; j < i; j++)
			if (nodes[j].nr_vnodes && nodes[j].zone == nodes[i].zone)
				break;
		if (j == i)
			nr_zones++;
	}
	return nr_zones;
}

static bool api_cluster_is_empty(struct http_request *req, bool *empty)
{
	size_t len = BITS_TO_LONGS(SD_NR_VDIS) * sizeof(long);
	unsigned long *inuse = xzalloc(len);
	struct sd_req hdr;
	int ret;

	sd_init_req(&hdr, SD_OP_READ_VDIS);
	hdr.data_length = len;
	ret = exec_local_req(&hdr, inuse);
	if (ret == SD_RES_SUCCESS)
		*empty = find_next_bit(inuse, SD_NR_VDIS, 0) == SD_NR_VDIS;
	else
		api_sd_error(req, ret);
	free(inuse);
	return ret == SD_RES_SUCCESS;
}

/* The stores sheep knows about, for the error of an unknown one */
static void api_no_store(struct http_request *req, const char *store)
{
	struct json_object *obj, *arr;
	char buf[512] = {};
	struct sd_req hdr;
	char *s, *save;

	obj = json_object_new_object();
	JSON_ADD_STRING(obj, "error", sd_strerror(SD_RES_NO_STORE));
	sd_init_req(&hdr, SD_OP_GET_STORE_LIST);
	hdr.data_length = sizeof(buf) - 1;
	if (exec_local_req(&hdr, buf) == SD_RES_SUCCESS) {
		arr = json_object_new_array();
		for (s = strtok_r(buf, " \n", &save); s;
		     s = strtok_r(NULL, " \n", &save))
			json_object_array_add(arr, json_object_new_string(s));
		json_object_object_add(obj, "stores", arr);
	}
	api_reply(req, BAD_REQUEST, obj);
}

static void api_post_cluster_format(struct http_request *req, char **segs,
				    struct json_object *body)
{
	static const char * const params[] = {
		"copies", "store", "block_size_shift", "strict", "lock",
		"recycle_vid", "use_uuid", "fixed_vnodes", "avoid_diskfull",
		"force", NULL,
	};
	bool strict, lock, recycle_vid, use_uuid, fixed_vnodes;
	bool avoid_diskfull, force, empty;
	uint64_t block_size_shift = 0;
	uint8_t copies, copy_policy;
	char store[STORE_LEN] = "plain";
	struct json_object *obj;
	struct sd_node *nodes;
	struct sd_req hdr;
	struct timeval tv;
	int nr, ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_copies(req, body, &copies, &copy_policy) ||
	    !api_param(req, body, "store", json_type_string, false, &obj) ||
	    !api_param_uint(req, body, "block_size_shift", false, 20, 31,
			    &block_size_shift) ||
	    !api_param_bool(req, body, "strict", &strict) ||
	    !api_param_bool(req, body, "lock", &lock) ||
	    !api_param_bool(req, body, "recycle_vid", &recycle_vid) ||
	    !api_param_bool(req, body, "use_uuid", &use_uuid) ||
	    !api_param_bool(req, body, "fixed_vnodes", &fixed_vnodes) ||
	    !api_param_bool(req, body, "avoid_diskfull", &avoid_diskfull) ||
	    !api_param_bool(req, body, "force", &force))
		return;
	if (obj) {
		if (json_object_get_string_len(obj) == 0 ||
		    json_object_get_string_len(obj) >= STORE_LEN) {
			api_error(req, BAD_REQUEST, "Invalid store");
			return;
		}
		pstrcpy(store, sizeof(store), json_object_get_string(obj));
	}

	nr = api_get_nodes(&nodes);
	if (nr < 0) {
		api_sd_error(req, -nr);
		return;
	}
	/* the vnode strategy has to match the one the sheep were started with */
	for (int i = 0; i < nr; i++) {
		struct sd_rsp *rsp = (struct sd_rsp *)&hdr;

		if (!nodes[i].nr_vnodes)
			continue;
		sd_init_req(&hdr, SD_OP_CLUSTER_STATUS);
		ret = api_exec(&nodes[i].nid, &hdr, NULL);
		if (ret != SD_RES_SUCCESS) {
			api_sd_error(req, ret);
			goto out;
		}
		if (!(rsp->cluster.flags & SD_CLUSTER_FLAG_AUTO_VNODES) !=
		    fixed_vnodes) {
			api_errorf(req, CONFLICT, "The vnode strategy of the "
				   "sheep is %s, set 'fixed_vnodes' to %s",
				   fixed_vnodes ? "auto" : "fixed",
				   fixed_vnodes ? "false" : "true");
			goto out;
		}
	}
	if (!force && copies > api_nr_zones(nodes, nr)) {
		api_errorf(req, CONFLICT, "The number of copies (%d) is larger "
			   "than the number of zones (%d), set 'force' to "
			   "format anyway", copies, api_nr_zones(nodes, nr));
		goto out;
	}
	if (!api_cluster_is_empty(req, &empty))
		goto out;
	if (!empty && !force) {
		api_error(req, CONFLICT, "The cluster is not empty, set 'force' "
			  "to format anyway");
		goto out;
	}

	gettimeofday(&tv, NULL);
	sd_init_req(&hdr, SD_OP_MAKE_FS);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = strlen(store) + 1;
	hdr.cluster.copies = copies;
	hdr.cluster.copy_policy = copy_policy;
	hdr.cluster.block_size_shift = block_size_shift;
	hdr.cluster.ctime = (uint64_t)tv.tv_sec << 32 | tv.tv_usec * 1000;
	if (strict)
		hdr.cluster.flags |= SD_CLUSTER_FLAG_STRICT;
	if (lock)
		hdr.cluster.flags |= SD_CLUSTER_FLAG_USE_LOCK;
	if (recycle_vid)
		hdr.cluster.flags |= SD_CLUSTER_FLAG_RECYCLE_VID;
#ifdef HAVE_DISKVNODES
	hdr.cluster.flags |= SD_CLUSTER_FLAG_DISKMODE;
#endif
	if (use_uuid)
		hdr.cluster.flags |= SD_CLUSTER_FLAG_STORE_UUID;
	if (!fixed_vnodes)
		hdr.cluster.flags |= SD_CLUSTER_FLAG_AUTO_VNODES;
	if (avoid_diskfull)
		hdr.cluster.flags |= SD_CLUSTER_FLAG_AVOID_DISKFULL;
	ret = exec_local_req(&hdr, store);
	if (ret == SD_RES_NO_STORE)
		api_no_store(req, store);
	else if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
out:
	free(nodes);
}

static void api_post_cluster_shutdown(struct http_request *req, char **segs,
				      struct json_object *body)
{
	static const char * const params[] = { NULL };

	if (api_check_params(req, body, params))
		api_exec_light(req, &sys->this_node.nid, SD_OP_SHUTDOWN);
}

static void api_post_cluster_recover(struct http_request *req, char **segs,
				     struct json_object *body)
{
	static const char * const params[] = { "force", NULL };
	struct sd_node *nodes;
	struct sd_req hdr;
	bool force;
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_bool(req, body, "force", &force))
		return;
	if (!strcmp(segs[2], "enable")) {
		api_exec_light(req, &sys->this_node.nid, SD_OP_ENABLE_RECOVER);
		return;
	}
	if (!strcmp(segs[2], "disable")) {
		api_exec_light(req, &sys->this_node.nid, SD_OP_DISABLE_RECOVER);
		return;
	}
	if (!force) {
		api_error(req, CONFLICT, "Forcing the recovery makes the current "
			  "nodes the new cluster, set 'force' to recover anyway");
		return;
	}
	nodes = xzalloc(sizeof(*nodes) * SD_MAX_NODES);
	sd_init_req(&hdr, SD_OP_FORCE_RECOVER);
	hdr.data_length = sizeof(*nodes) * SD_MAX_NODES;
	ret = exec_local_req(&hdr, nodes);
	free(nodes);
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
}

static void api_post_cluster_reweight(struct http_request *req, char **segs,
				      struct json_object *body)
{
	static const char * const params[] = { NULL };

	if (api_check_params(req, body, params))
		api_exec_light(req, &sys->this_node.nid, SD_OP_REWEIGHT);
}

static void api_post_cluster_alter_copy(struct http_request *req, char **segs,
					struct json_object *body)
{
	static const char * const params[] = { "copies", "force", NULL };
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	uint8_t copies, copy_policy;
	struct sd_node *nodes;
	bool force;
	int nr, ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_copies(req, body, &copies, &copy_policy) ||
	    !api_param_bool(req, body, "force", &force))
		return;
	if (!copies) {
		api_error(req, BAD_REQUEST, "Missing parameter 'copies'");
		return;
	}
	if (copy_policy) {
		api_error(req, BAD_REQUEST, "Changing to erasure coding is not "
			  "supported");
		return;
	}
	nr = api_get_nodes(&nodes);
	if (nr < 0) {
		api_sd_error(req, -nr);
		return;
	}
	free(nodes);
	if (!force && copies > nr) {
		api_errorf(req, CONFLICT, "The number of copies (%d) is larger "
			   "than the number of nodes (%d), set 'force' to "
			   "change it anyway", copies, nr);
		return;
	}
	sd_init_req(&hdr, SD_OP_CLUSTER_STATUS);
	ret = exec_local_req(&hdr, NULL);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		return;
	}
	if (rsp->cluster.copy_policy) {
		api_error(req, CONFLICT, "The cluster uses erasure coding, "
			  "changing its redundancy is not supported");
		return;
	}
	if (rsp->cluster.nr_copies == copies) {
		api_errorf(req, CONFLICT, "The number of copies is already %d",
			   copies);
		return;
	}
	sd_init_req(&hdr, SD_OP_ALTER_CLUSTER_COPY);
	hdr.cluster.copies = copies;
	ret = exec_local_req(&hdr, NULL);
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
}

/* Nodes */

static void api_post_node_kill(struct http_request *req, char **segs,
			       struct json_object *body)
{
	static const char * const params[] = { NULL };
	struct sd_node *nodes, *n;
	int id;

	if (!api_check_params(req, body, params))
		return;
	n = api_lookup_node(req, segs[1], &nodes, &id);
	if (!n)
		return;
	api_exec_light(req, &n->nid, SD_OP_KILL_NODE);
	free(nodes);
}

static void api_post_node_reset(struct http_request *req, char **segs,
				struct json_object *body)
{
	static const char * const params[] = { NULL };
	struct sd_node *nodes, *n;
	int id;

	if (!api_check_params(req, body, params))
		return;
	n = api_lookup_node(req, segs[1], &nodes, &id);
	if (!n)
		return;
	api_exec_light(req, &n->nid, SD_OP_RESET);
	free(nodes);
}

static void api_post_node_md(struct http_request *req, char **segs,
			     struct json_object *body)
{
	static const char * const params[] = { "disks", "force", NULL };
	bool plug = !strcmp(segs[3], "plug"), force;
	struct sd_node *nodes, *n;
	struct json_object *disks;
	struct strbuf buf = STRBUF_INIT;
	struct sd_req hdr;
	size_t nr;
	int id, ret;

	if (!api_check_params(req, body, params) ||
	    !api_param(req, body, "disks", json_type_array, true, &disks) ||
	    !api_param_bool(req, body, "force", &force))
		return;
	nr = json_object_array_length(disks);
	if (nr == 0) {
		api_error(req, BAD_REQUEST, "Parameter 'disks' is empty");
		return;
	}
	for (size_t i = 0; i < nr; i++) {
		struct json_object *d = json_object_array_get_idx(disks, i);
		const char *path;

		if (!json_object_is_type(d, json_type_string) ||
		    !(path = json_object_get_string(d))[0] ||
		    strchr(path, ',')) {
			api_error(req, BAD_REQUEST, "Parameter 'disks' must be "
				  "an array of paths without ','");
			goto out;
		}
		if (i)
			strbuf_addch(&buf, ',');
		strbuf_addstr(&buf, path);
	}
	if (plug && !force) {
		api_error(req, CONFLICT, "The directories to be plugged will be "
			  "purged, set 'force' to plug them anyway");
		goto out;
	}
	n = api_lookup_node(req, segs[1], &nodes, &id);
	if (!n)
		goto out;
	sd_init_req(&hdr, plug ? SD_OP_MD_PLUG : SD_OP_MD_UNPLUG);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = buf.len + 1;
	ret = api_exec(&n->nid, &hdr, buf.buf);
	free(nodes);
	if (ret == SD_RES_UNKNOWN)
		/* none of the disks could be (un)plugged */
		api_errorf(req, BAD_REQUEST, "No disk was %s, see the log of "
			   "the node", plug ? "plugged" : "unplugged");
	else if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
out:
	strbuf_release(&buf);
}

static void api_put_node_loglevel(struct http_request *req, char **segs,
				  struct json_object *body)
{
	static const char * const params[] = { "level", NULL };
	struct sd_node *nodes, *n;
	struct json_object *obj = NULL;
	struct sd_req hdr;
	int32_t level = -1;
	int id, ret;

	if (!api_check_params(req, body, params))
		return;
	json_object_object_get_ex(body, "level", &obj);
	if (obj && json_object_is_type(obj, json_type_string)) {
		for (int i = 0; i < (int)ARRAY_SIZE(api_loglevels); i++)
			if (!strcmp(json_object_get_string(obj),
				    api_loglevels[i]))
				level = i;
	} else if (obj && json_object_is_type(obj, json_type_int)) {
		int64_t v = json_object_get_int64(obj);

		if (v >= 0 && v < (int64_t)ARRAY_SIZE(api_loglevels))
			level = v;
	}
	if (!obj) {
		api_error(req, BAD_REQUEST, "Missing parameter 'level'");
		return;
	}
	if (level < 0) {
		api_error(req, BAD_REQUEST, "Parameter 'level' must be a log "
			  "level, see /loglevels");
		return;
	}
	n = api_lookup_node(req, segs[1], &nodes, &id);
	if (!n)
		return;
	sd_init_req(&hdr, SD_OP_SET_LOGLEVEL);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(level);
	ret = api_exec(&n->nid, &hdr, &level);
	free(nodes);
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_get_node_loglevel(req, segs);
}

static void api_put_node_throttle(struct http_request *req, char **segs,
				  struct json_object *body)
{
	static const char * const params[] = {
		"max_exec_count", "queue_work_interval", NULL,
	};
	struct recovery_throttling rthrottle = {};
	uint64_t max = 0, interval = 0;
	struct sd_node *nodes, *n;
	struct sd_req hdr;
	int id, ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_uint(req, body, "max_exec_count", true, 0, UINT32_MAX,
			    &max) ||
	    !api_param_uint(req, body, "queue_work_interval", true, 0,
			    INT64_MAX, &interval))
		return;
	if (!max != !interval) {
		api_error(req, BAD_REQUEST, "Set both 'max_exec_count' and "
			  "'queue_work_interval' to enable the throttling, or "
			  "both to 0 to disable it");
		return;
	}
	n = api_lookup_node(req, segs[1], &nodes, &id);
	if (!n)
		return;
	rthrottle.max_exec_count = max;
	rthrottle.queue_work_interval = interval;
	sd_init_req(&hdr, SD_OP_SET_RECOVERY);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(rthrottle);
	ret = api_exec(&n->nid, &hdr, &rthrottle);
	free(nodes);
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_get_node_throttle(req, segs);
}

static void api_put_node_vnodes(struct http_request *req, char **segs,
				struct json_object *body)
{
	static const char * const params[] = { "vnodes", NULL };
	struct sd_node *nodes, *n;
	uint64_t vnodes = 0;
	struct sd_req hdr;
	int32_t nr_vnodes;
	int id, ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_uint(req, body, "vnodes", true, 1, UINT16_MAX, &vnodes))
		return;
	n = api_lookup_node(req, segs[1], &nodes, &id);
	if (!n)
		return;
	nr_vnodes = vnodes;
	sd_init_req(&hdr, SD_OP_SET_VNODES);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(nr_vnodes);
	ret = api_exec(&n->nid, &hdr, &nr_vnodes);
	free(nodes);
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
}

/* ACLs */

/*
 * Serializes the read-modify-write updates of ACL and host inodes made here;
 * like dog's, they race with the ones of other nodes or of dog itself.
 */
static struct sd_mutex api_inode_lock = SD_MUTEX_INITIALIZER;

/* Read the header of the VDI 'name' without an ACL, ie an ACL or a host */
static int api_read_header(const char *name, uint32_t *vid,
			   struct sd_inode_header *h)
{
	char buf[SD_MAX_VDI_LEN + SD_MAX_VDI_TAG_LEN] = {};
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	int ret;

	pstrcpy(buf, SD_MAX_VDI_LEN, name);
	sd_init_req(&hdr, SD_OP_GET_VDI_INFO);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(buf);
	ret = exec_local_req(&hdr, buf);
	if (ret != SD_RES_SUCCESS)
		return ret;
	*vid = rsp->vdi.vdi_id;
	return sd_read_object(vid_to_vdi_oid(*vid), (char *)h,
			      SD_INODE_HEADER_SIZE, 0);
}

/*
 * Look up the ACL 'name' and read its header into 'h', if not NULL;
 * replies and returns false if there is none.
 */
static bool api_lookup_acl(struct http_request *req, const char *name,
			   uint32_t *vid, struct sd_inode_header *h)
{
	struct sd_inode_header *buf = h ? : xmalloc(SD_INODE_HEADER_SIZE);
	int ret = api_read_header(name, vid, buf);

	if (ret == SD_RES_SUCCESS && !vdi_is_acl(buf))
		ret = SD_RES_NO_VDI;
	if (!h)
		free(buf);
	if (ret == SD_RES_NO_VDI)
		api_errorf(req, NOT_FOUND, "No such ACL '%s'", name);
	else if (ret != SD_RES_SUCCESS)
		api_sd_error(req, ret);
	return ret == SD_RES_SUCCESS;
}

/* A string parameter of at most 'max' - 1 characters, not empty */
static bool api_param_name(struct http_request *req, struct json_object *body,
			   const char *name, size_t max, const char **val)
{
	struct json_object *obj;

	if (!api_param(req, body, name, json_type_string, true, &obj))
		return false;
	*val = json_object_get_string(obj);
	if (!**val || strlen(*val) >= max) {
		api_errorf(req, BAD_REQUEST, "Parameter '%s' must have 1 to "
			   "%zu characters", name, max - 1);
		return false;
	}
	return true;
}

static int api_new_vdi(const char *name, uint32_t flags, uint32_t *vid)
{
	char buf[SD_MAX_VDI_LEN] = {};
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	int ret;

	pstrcpy(buf, sizeof(buf), name);
	sd_init_req(&hdr, SD_OP_NEW_VDI);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(buf);
	hdr.vdi.vdi_size = SD_INODE_SIZE;
	hdr.vdi.vdi_flags = flags;
	ret = exec_local_req(&hdr, buf);
	if (ret == SD_RES_SUCCESS)
		*vid = rsp->vdi.vdi_id;
	return ret;
}

static int api_del_vdi(const char *name)
{
	char buf[SD_MAX_VDI_LEN] = {};
	struct sd_req hdr;

	pstrcpy(buf, sizeof(buf), name);
	sd_init_req(&hdr, SD_OP_DEL_VDI);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(buf);
	return exec_local_req(&hdr, buf);
}

struct acl_refs {
	uint32_t acl;
	unsigned int count;
};

static void count_acl_refs(struct sd_inode *inode, void *data)
{
	struct acl_refs *refs = data;

	if (inode->header.acl_id == refs->acl)
		refs->count++;
}

/* The number of VDIs in the ACL 'acl', in '*count' */
static int api_count_acl_refs(uint32_t acl, unsigned int *count)
{
	struct acl_refs refs = { .acl = acl };
	int ret = api_parse_vdis(false, false, count_acl_refs, &refs);

	*count = refs.count;
	return ret;
}

static void api_post_acls(struct http_request *req, char **segs,
			  struct json_object *body)
{
	static const char * const params[] = { "name", "force", NULL };
	struct json_object *obj;
	const char *name;
	unsigned int count;
	uint32_t vid = 0;
	bool force;
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_name(req, body, "name", SD_MAX_VDI_LEN, &name) ||
	    !api_param_bool(req, body, "force", &force))
		return;
	/* 'any' and 'none' mean every ACL and no ACL to dog */
	if (!strcmp(name, "any") || !strcmp(name, "none") || strchr(name, '/')) {
		api_errorf(req, BAD_REQUEST, "'%s' cannot name an ACL", name);
		return;
	}
	ret = api_new_vdi(name, SD_VDI_FLAG_ACL, &vid);
	if (ret == SD_RES_VDI_EXIST) {
		api_errorf(req, CONFLICT, "A VDI '%s' exists already", name);
		return;
	} else if (ret != SD_RES_SUCCESS) {
		api_write_error(req, ret);
		return;
	}
	/* VDIs left behind by a deleted ACL of the same id would join it */
	ret = api_count_acl_refs(vid, &count);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		return;
	}
	if (count && !force) {
		api_del_vdi(name);
		api_errorf(req, CONFLICT, "%u VDIs refer to the id %"PRIx32
			   " of the new ACL, set 'force' to create it anyway",
			   count, vid);
		return;
	}
	obj = json_object_new_object();
	JSON_ADD_STRING(obj, "name", name);
	json_add_u32(obj, "vdi_id", vid);
	api_reply(req, CREATED, obj);
}

static void api_delete_acl(struct http_request *req, char **segs,
			   struct json_object *body)
{
	static const char * const params[] = { "force", NULL };
	unsigned int count;
	uint32_t vid;
	bool force;
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_bool(req, body, "force", &force) ||
	    !api_lookup_acl(req, segs[1], &vid, NULL))
		return;
	ret = api_count_acl_refs(vid, &count);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		return;
	}
	if (count && !force) {
		api_errorf(req, CONFLICT, "The ACL still contains %u VDIs, set "
			   "'force' to delete it anyway", count);
		return;
	}
	ret = api_del_vdi(segs[1]);
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
}

/* Add the VDI to the ACL or remove it, sheep makes the change */
static void api_acl_change_vdi(struct http_request *req, const char *aclname,
			       const char *vdiname, bool add, uint32_t nsid,
			       bool force)
{
	struct sd_req hdr;
	uint32_t acl, vid;
	int ret;

	if (api_refuse_internal_vdi(req, vdiname) ||
	    !api_lookup_acl(req, aclname, &acl, NULL))
		return;
	ret = api_lookup_vdi(vdiname, &vid);
	if (ret == SD_RES_NO_VDI) {
		api_errorf(req, NOT_FOUND, "No such VDI '%s'", vdiname);
		return;
	} else if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		return;
	}
	sd_init_req(&hdr, add ? SD_OP_ACL_ADD_VDI : SD_OP_ACL_DEL_VDI);
	hdr.acl_vdi.acl = acl;
	hdr.acl_vdi.vid = vid;
	hdr.acl_vdi.nsid = nsid;
	if (force)
		hdr.acl_vdi.flags = SD_ACL_VDI_FORCE;
	ret = exec_local_req(&hdr, NULL);
	switch (ret) {
	case SD_RES_SUCCESS:
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
		break;
	case SD_RES_VDI_IN_ACL:
		api_error(req, CONFLICT, "The ACL contains the VDI already");
		break;
	case SD_RES_VDI_NOT_IN_ACL:
		api_error(req, NOT_FOUND, "The ACL doesn't contain the VDI");
		break;
	case SD_RES_VDI_DENIED:
		api_error(req, CONFLICT, "The VDI is in another ACL");
		break;
	case SD_RES_NSID_IN_USE:
		api_errorf(req, CONFLICT, "NSID %"PRIu32" is in use", nsid);
		break;
	case SD_RES_ACL_FULL:
		api_errorf(req, CONFLICT, "All %d NSIDs of the ACL are in use",
			   SD_MAX_NSID);
		break;
	case SD_RES_VDI_LOCKED:
		api_error(req, CONFLICT, "The VDI is still locked, set 'force' "
			  "to remove it anyway");
		break;
	case SD_RES_AGAIN:
		api_error(req, CONFLICT, "Another ACL change of the VDI is in "
			  "progress");
		break;
	default:
		api_write_error(req, ret);
		break;
	}
}

static void api_post_acl_vdis(struct http_request *req, char **segs,
			      struct json_object *body)
{
	static const char * const params[] = { "vdi", "nsid", NULL };
	uint64_t nsid = 0;
	const char *vdi;

	if (!api_check_params(req, body, params) ||
	    !api_param_name(req, body, "vdi", SD_MAX_VDI_LEN, &vdi) ||
	    !api_param_uint(req, body, "nsid", false, 1, SD_MAX_NSID, &nsid))
		return;
	api_acl_change_vdi(req, segs[1], vdi, true, nsid, false);
}

static void api_delete_acl_vdi(struct http_request *req, char **segs,
			       struct json_object *body)
{
	static const char * const params[] = { "force", NULL };
	bool force;

	if (!api_check_params(req, body, params) ||
	    !api_param_bool(req, body, "force", &force))
		return;
	api_acl_change_vdi(req, segs[1], segs[3], false, 0, force);
}

/*
 * Write 'len' bytes of the ACL header at 'p' back; the write notifies nvmet
 * on the nodes holding a copy of the inode, see peer_write_obj().
 */
static int api_write_acl_header(uint32_t acl, struct sd_inode_header *h,
				void *p, size_t len)
{
	return sd_write_object(vid_to_vdi_oid(acl), p, len,
			       (char *)p - (char *)h, false);
}

static void api_acl_change_member(struct http_request *req, const char *aclname,
				  const char *member, bool add)
{
	struct sd_inode_header *h = xmalloc(SD_INODE_HEADER_SIZE);
	char *slot = NULL;
	uint32_t acl;
	int ret;

	sd_mutex_lock(&api_inode_lock);
	if (!api_lookup_acl(req, aclname, &acl, h))
		goto out;
	for (size_t i = 0; i + SD_MAX_VDI_LEN <= sizeof(h->metadata);
	     i += SD_MAX_VDI_LEN) {
		char *item = (char *)&h->metadata[i];

		if (!strncmp(item, member, SD_MAX_VDI_LEN)) {
			if (add) {
				api_error(req, CONFLICT, "The ACL contains "
					  "the member already");
				goto out;
			}
			slot = item;
			break;
		}
		if (add && !slot && !item[0])
			slot = item;
	}
	if (!slot) {
		if (add)
			api_error(req, CONFLICT, "The member list of the ACL "
				  "is full");
		else
			api_error(req, NOT_FOUND, "The ACL doesn't contain the "
				  "member");
		goto out;
	}
	memset(slot, 0, SD_MAX_VDI_LEN);
	if (add)
		memcpy(slot, member, strlen(member));
	ret = api_write_acl_header(acl, h, slot, SD_MAX_VDI_LEN);
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
out:
	sd_mutex_unlock(&api_inode_lock);
	free(h);
}

static void api_post_acl_members(struct http_request *req, char **segs,
				 struct json_object *body)
{
	static const char * const params[] = { "member", NULL };
	const char *member;

	/* a member fills its slot, it needn't be NUL terminated */
	if (!api_check_params(req, body, params) ||
	    !api_param_name(req, body, "member", SD_MAX_VDI_LEN + 1, &member))
		return;
	api_acl_change_member(req, segs[1], member, true);
}

static void api_delete_acl_member(struct http_request *req, char **segs,
				  struct json_object *body)
{
	static const char * const params[] = { NULL };

	if (!api_check_params(req, body, params))
		return;
	if (strlen(segs[3]) > SD_MAX_VDI_LEN)
		api_error(req, NOT_FOUND, "The ACL doesn't contain the member");
	else
		api_acl_change_member(req, segs[1], segs[3], false);
}

/* Register an owner of the ACL, or unregister it */
static void api_acl_change_owner(struct http_request *req, const char *aclname,
				 const char *owner, bool add)
{
	char buf[SD_MAX_VDI_LEN] = {};
	struct sd_req hdr;
	uint32_t acl;
	int ret;

	if (strlen(owner) >= SD_MAX_VDI_LEN) {
		api_errorf(req, BAD_REQUEST, "An owner has at most %d "
			   "characters", SD_MAX_VDI_LEN - 1);
		return;
	}
	if (!api_lookup_acl(req, aclname, &acl, NULL))
		return;
	pstrcpy(buf, sizeof(buf), owner);
	sd_init_req(&hdr, add ? SD_OP_REGISTER_VDI : SD_OP_UNREGISTER_VDI);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(buf);
	hdr.vdi_lock.vid = acl;
	hdr.vdi_lock.acl = LOCK_TYPE_SHARED;
	ret = exec_local_req(&hdr, buf);
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
}

static void api_post_acl_owners(struct http_request *req, char **segs,
				struct json_object *body)
{
	static const char * const params[] = { "owner", NULL };
	const char *owner;

	if (!api_check_params(req, body, params) ||
	    !api_param_name(req, body, "owner", SD_MAX_VDI_LEN, &owner))
		return;
	api_acl_change_owner(req, segs[1], owner, true);
}

static void api_delete_acl_owner(struct http_request *req, char **segs,
				 struct json_object *body)
{
	static const char * const params[] = { NULL };

	if (api_check_params(req, body, params))
		api_acl_change_owner(req, segs[1], segs[3], false);
}

/*
 * Set or clear SD_VDI_FLAG_DENY: an ACL with it set allows no host, and the
 * NVMe target disconnects the controllers of all of them.
 */
static void api_post_acl_deny(struct http_request *req, char **segs,
			      struct json_object *body)
{
	static const char * const params[] = { NULL };
	struct sd_inode_header *h;
	bool deny = !strcmp(segs[2], "deny");
	uint32_t acl;
	int ret;

	if (!api_check_params(req, body, params))
		return;
	h = xmalloc(SD_INODE_HEADER_SIZE);
	sd_mutex_lock(&api_inode_lock);
	if (!api_lookup_acl(req, segs[1], &acl, h))
		goto out;
	if (deny)
		h->vdi_flags |= SD_VDI_FLAG_DENY;
	else
		h->vdi_flags &= ~SD_VDI_FLAG_DENY;
	ret = api_write_acl_header(acl, h, &h->vdi_flags,
				   sizeof(h->vdi_flags));
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
out:
	sd_mutex_unlock(&api_inode_lock);
	free(h);
}

/*
 * VDI writes.  A VDI name is only unique within its ACL, so like dog's '-A'
 * the parameter "acl" names the ACL the VDI is looked up in, or created in:
 * no ACL if it's missing.
 */

/* The number of data index entries dog vdi delete zeroes in one write */
#define API_RECLAIM_BATCH 128

/*
 * The ACL parameter 'name': an ACL, "none" (or missing) for no ACL,
 * "shared" for the VDIs shared without ACL, and "any" for all, which only
 * does to look up an existing VDI, not for a 'new' one.
 */
static bool api_param_acl(struct http_request *req, struct json_object *body,
			  const char *name, bool new, uint32_t *acl)
{
	struct json_object *obj;
	const char *s;

	*acl = LOCK_TYPE_NORMAL;
	if (!api_param(req, body, name, json_type_string, false, &obj))
		return false;
	if (!obj)
		return true;
	s = json_object_get_string(obj);
	if (!strcmp(s, "none"))
		return true;
	if (!strcmp(s, "shared")) {
		*acl = LOCK_TYPE_SHARED;
		return true;
	}
	if (!strcmp(s, "any")) {
		if (new) {
			api_errorf(req, BAD_REQUEST, "'any' cannot be the ACL "
				   "of a new VDI");
			return false;
		}
		*acl = LOCK_TYPE_ANY;
		return true;
	}
	return api_lookup_acl(req, s, acl, NULL);
}

/*
 * The snapshot of a VDI, its id or its tag: '*snapid' is 0 and 'tag' (of
 * SD_MAX_VDI_TAG_LEN bytes) empty if the parameter is missing
 */
static bool api_param_snapshot(struct http_request *req,
			       struct json_object *body, bool required,
			       uint32_t *snapid, char *tag)
{
	struct json_object *obj;

	*snapid = 0;
	tag[0] = '\0';
	if (!json_object_object_get_ex(body, "snapshot", &obj) ||
	    json_object_is_type(obj, json_type_null)) {
		if (!required)
			return true;
		api_error(req, BAD_REQUEST, "Missing parameter 'snapshot'");
		return false;
	}
	if (json_object_is_type(obj, json_type_int)) {
		int64_t v = json_object_get_int64(obj);

		if (v >= 1 && v <= UINT32_MAX) {
			*snapid = v;
			return true;
		}
	} else if (json_object_is_type(obj, json_type_string)) {
		const char *s = json_object_get_string(obj);

		if (*s && strlen(s) < SD_MAX_VDI_TAG_LEN) {
			pstrcpy(tag, SD_MAX_VDI_TAG_LEN, s);
			return true;
		}
	}
	api_errorf(req, BAD_REQUEST, "Parameter 'snapshot' must be a snapshot "
		   "id or a tag of 1 to %d characters", SD_MAX_VDI_TAG_LEN - 1);
	return false;
}

/* A size in bytes: a number, or a string with a suffix like "10G" */
static bool api_param_size(struct http_request *req, struct json_object *body,
			   const char *name, uint64_t *size)
{
	struct json_object *obj;

	if (!json_object_object_get_ex(body, name, &obj) ||
	    json_object_is_type(obj, json_type_null)) {
		api_errorf(req, BAD_REQUEST, "Missing parameter '%s'", name);
		return false;
	}
	if (json_object_is_type(obj, json_type_int)) {
		int64_t v = json_object_get_int64(obj);

		if (v >= 0) {
			*size = v;
			return true;
		}
	} else if (json_object_is_type(obj, json_type_string)) {
		const char *s = json_object_get_string(obj);

		if (isdigit((unsigned char)*s) && option_parse_size(s, size) == 0)
			return true;
	}
	api_errorf(req, BAD_REQUEST, "Parameter '%s' must be a number of bytes, "
		   "or a string with a suffix B, K, M, G, T or P", name);
	return false;
}

/* The error of a request on the VDI 'name' */
static void api_vdi_error(struct http_request *req, const char *name, int ret)
{
	switch (ret) {
	case SD_RES_NO_VDI:
		api_errorf(req, NOT_FOUND, "No such VDI '%s'", name);
		break;
	case SD_RES_VDI_DENIED:
		api_errorf(req, NOT_FOUND, "VDI '%s' is in another ACL, see the "
			   "parameter 'acl'", name);
		break;
	case SD_RES_NO_TAG:
		api_errorf(req, NOT_FOUND, "No such snapshot of VDI '%s'", name);
		break;
	case SD_RES_VDI_EXIST:
		api_errorf(req, CONFLICT, "A VDI '%s' exists already", name);
		break;
	case SD_RES_VDI_LOCKED:
		api_errorf(req, CONFLICT, "VDI '%s' is locked", name);
		break;
	case SD_RES_VDI_NOT_LOCKED:
		api_errorf(req, CONFLICT, "VDI '%s' is not locked", name);
		break;
	case SD_RES_FULL_VDI:
	case SD_RES_READONLY:
		api_error(req, CONFLICT, sd_strerror(ret));
		break;
	default:
		api_write_error(req, ret);
		break;
	}
}

/* Look up the VDI 'name', or its snapshot 'snapid' resp. 'tag', in 'acl' */
static int api_find_vdi(const char *name, uint32_t snapid, const char *tag,
			uint32_t acl, uint32_t *vid)
{
	char buf[SD_MAX_VDI_LEN + SD_MAX_VDI_TAG_LEN] = {};
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	int ret;

	if (strlen(name) >= SD_MAX_VDI_LEN)
		return SD_RES_NO_VDI;
	pstrcpy(buf, SD_MAX_VDI_LEN, name);
	if (tag)
		pstrcpy(buf + SD_MAX_VDI_LEN, SD_MAX_VDI_TAG_LEN, tag);
	sd_init_req(&hdr, SD_OP_GET_VDI_INFO);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(buf);
	hdr.vdi.snapid = snapid;
	hdr.vdi.acl = acl;
	ret = exec_local_req(&hdr, buf);
	if (ret == SD_RES_SUCCESS)
		*vid = rsp->vdi.vdi_id;
	return ret;
}

/*
 * Look up the VDI and read its header into 'h', if not NULL; replies and
 * returns false if that fails
 */
static bool api_open_vdi(struct http_request *req, const char *name,
			 uint32_t snapid, const char *tag, uint32_t acl,
			 uint32_t *vid, struct sd_inode_header *h)
{
	int ret = api_find_vdi(name, snapid, tag, acl, vid);

	if (ret == SD_RES_SUCCESS && h)
		ret = sd_read_object(vid_to_vdi_oid(*vid), (char *)h,
				     SD_INODE_HEADER_SIZE, 0);
	if (ret != SD_RES_SUCCESS) {
		api_vdi_error(req, name, ret);
		return false;
	}
	return true;
}

/* The ACLs and the hosts have their own endpoints */
static bool api_is_data_vdi(struct http_request *req, const char *name,
			    const struct sd_inode_header *h)
{
	if (vdi_is_acl(h)) {
		api_errorf(req, CONFLICT, "'%s' is an ACL, see /acls", name);
		return false;
	}
	if (vdi_is_member(h)) {
		api_errorf(req, CONFLICT, "'%s' is an NVMe host, see "
			   "/nvme/hosts", name);
		return false;
	}
	return true;
}

/*
 * The error of creating the VDI 'name': VDI names are unique across the
 * ACLs, the lookups of other requests are limited to one
 */
static void api_new_vdi_error(struct http_request *req, const char *name,
			      int ret)
{
	if (ret == SD_RES_VDI_DENIED)
		api_errorf(req, CONFLICT, "A VDI '%s' exists in another ACL",
			   name);
	else
		api_vdi_error(req, name, ret);
}

static int api_new_data_vdi(const char *name, uint64_t size, uint32_t base_vid,
			    uint32_t acl, bool snapshot, uint8_t copies,
			    uint8_t copy_policy, uint8_t store_policy,
			    uint8_t block_size_shift, uint32_t *vid)
{
	char buf[SD_MAX_VDI_LEN] = {};
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	int ret;

	pstrcpy(buf, sizeof(buf), name);
	sd_init_req(&hdr, SD_OP_NEW_VDI);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(buf);
	hdr.vdi.base_vdi_id = base_vid;
	hdr.vdi.snapid = snapshot ? 1 : 0;
	hdr.vdi.vdi_size = size;
	hdr.vdi.copies = copies;
	hdr.vdi.copy_policy = copy_policy;
	hdr.vdi.store_policy = store_policy;
	hdr.vdi.block_size_shift = block_size_shift;
	hdr.vdi.acl = acl;
	ret = exec_local_req(&hdr, buf);
	if (ret == SD_RES_SUCCESS)
		*vid = rsp->vdi.vdi_id;
	return ret;
}

/*
 * Create the data objects of the new VDI 'vid': with the data of the VDI
 * 'src' it is cloned from, if not NULL, where that has data, else empty
 * ones; those 'src' has no data in only with 'prealloc'.  'nr_objs' is the
 * number of objects of the VDI.
 */
static int api_fill_vdi(uint32_t vid, const struct sd_inode *src,
			uint32_t nr_objs, bool prealloc)
{
	struct sd_inode *inode = xmalloc(sizeof(*inode));
	uint64_t object_size;
	char *buf = NULL;
	int ret;

	ret = sd_read_object(vid_to_vdi_oid(vid), (char *)inode,
			     sizeof(*inode), 0);
	if (ret != SD_RES_SUCCESS)
		goto out;
	object_size = UINT64_C(1) << inode->header.block_size_shift;
	if (src)
		buf = xmalloc(object_size);
	for (uint32_t idx = 0; idx < nr_objs; idx++) {
		uint32_t src_vid = src ? sd_inode_get_vid(src, idx) : 0;
		unsigned int len = 0;

		if (src_vid) {
			ret = sd_read_object(vid_to_data_oid(src_vid, idx), buf,
					     object_size, 0);
			if (ret != SD_RES_SUCCESS)
				goto out;
			len = object_size;
		} else if (!prealloc)
			continue;
		ret = sd_write_object(vid_to_data_oid(vid, idx), buf, len, 0,
				      true);
		if (ret != SD_RES_SUCCESS)
			goto out;
		sd_inode_set_vid(inode, idx, vid);
		ret = sd_inode_write_vid(inode, idx, vid, vid, 0, false, true);
		if (ret != SD_RES_SUCCESS)
			goto out;
	}
out:
	free(buf);
	free(inode);
	return ret;
}

/*
 * Delete the VDI 'name', or its snapshot: like dog, zero its data index
 * first, which has the gateway drop the references of its objects; sheep
 * only deletes a VDI without any.  A hypervolume's objects sheep deletes
 * itself.
 */
static int api_delete_vdi_objs(const char *name, uint32_t snapid,
			       const char *tag, uint32_t acl, uint32_t vid,
			       const struct sd_inode_header *h)
{
	char buf[SD_MAX_VDI_LEN + SD_MAX_VDI_TAG_LEN] = {};
	uint32_t *index = NULL, nr = 0, i = 0;
	struct sd_req hdr;
	int ret;

	if (!vdi_is_acl(h) && !vdi_is_member(h) &&
	    !sd_store_policy_is_hyper(h))
		nr = count_data_objs(h);
	if (nr) {
		index = xmalloc(nr * sizeof(*index));
		ret = sd_read_object(vid_to_vdi_oid(vid), (char *)index,
				     nr * sizeof(*index),
				     offsetof(struct sd_inode, data_vdi_id));
		if (ret != SD_RES_SUCCESS)
			goto out;
	}
	while (i < nr) {
		uint32_t start, n = 0;

		while (i < nr && !index[i])
			i++;
		if (i == nr)
			break;
		for (start = i; i < nr && n < API_RECLAIM_BATCH; i++) {
			if (index[i]) {
				index[i] = 0;
				n++;
			}
		}
		ret = sd_write_object(vid_to_vdi_oid(vid),
				      (char *)&index[start],
				      (i - start) * sizeof(*index),
				      offsetof(struct sd_inode,
					       data_vdi_id[start]), false);
		if (ret != SD_RES_SUCCESS)
			goto out;
	}

	pstrcpy(buf, SD_MAX_VDI_LEN, name);
	if (tag)
		pstrcpy(buf + SD_MAX_VDI_LEN, SD_MAX_VDI_TAG_LEN, tag);
	sd_init_req(&hdr, SD_OP_DEL_VDI);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(buf);
	hdr.vdi.snapid = snapid;
	hdr.vdi.acl = acl;
	ret = exec_local_req(&hdr, buf);
out:
	free(index);
	return ret;
}

static void api_post_vdis(struct http_request *req, char **segs,
			  struct json_object *body)
{
	static const char * const params[] = {
		"name", "size", "copies", "hyper", "block_size_shift",
		"prealloc", "uuid", "acl", NULL,
	};
	uint64_t size, block_size_shift = 0, object_size, max_size;
	struct json_object *obj, *uuid_obj;
	uint8_t copies, copy_policy;
	bool hyper, prealloc;
	const char *name;
	struct sd_req hdr;
	uint32_t acl, vid;
	uuid_t uuid;
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_name(req, body, "name", SD_MAX_VDI_LEN, &name) ||
	    api_refuse_internal_vdi(req, name) ||
	    !api_param_size(req, body, "size", &size) ||
	    !api_param_copies(req, body, &copies, &copy_policy) ||
	    !api_param_bool(req, body, "hyper", &hyper) ||
	    !api_param_uint(req, body, "block_size_shift", false, 20, 31,
			    &block_size_shift) ||
	    !api_param_bool(req, body, "prealloc", &prealloc) ||
	    !api_param(req, body, "uuid", json_type_string, false,
		       &uuid_obj) ||
	    !api_param_acl(req, body, "acl", true, &acl))
		return;
	if (hyper && block_size_shift) {
		api_error(req, BAD_REQUEST, "A hypervolume has the default "
			  "object size, 'block_size_shift' cannot be set");
		return;
	}
	uuid_clear(uuid);
	if (uuid_obj && uuid_parse(json_object_get_string(uuid_obj), uuid)) {
		api_error(req, BAD_REQUEST, "Parameter 'uuid' must be a UUID");
		return;
	}

	if (hyper)
		block_size_shift = SD_DEFAULT_BLOCK_SIZE_SHIFT;
	if (!block_size_shift) {
		struct sd_rsp *rsp = (struct sd_rsp *)&hdr;

		sd_init_req(&hdr, SD_OP_CLUSTER_STATUS);
		ret = exec_local_req(&hdr, NULL);
		if (ret == SD_RES_SUCCESS && !rsp->cluster.ctime)
			ret = SD_RES_WAIT_FOR_FORMAT;
		if (ret != SD_RES_SUCCESS) {
			api_sd_error(req, ret);
			return;
		}
		object_size = UINT64_C(1) << rsp->cluster.block_size_shift;
	} else
		object_size = UINT64_C(1) << block_size_shift;
	max_size = MIN(hyper ? (uint64_t)SD_MAX_VDI_SIZE :
		       object_size * OLD_MAX_DATA_OBJS,
		       (uint64_t)SD_MAX_VDI_SIZE);
	if (size > max_size) {
		api_errorf(req, BAD_REQUEST, "The size is larger than %"PRIu64
			   " bytes%s", max_size, hyper ? "" :
			   ", set 'hyper' or a larger 'block_size_shift'");
		return;
	}

	ret = api_new_data_vdi(name, size, 0, acl, false, copies, copy_policy,
			       hyper ? SD_HYPER_STORE_POLICY :
			       SD_DEFAULT_STORE_POLICY, block_size_shift, &vid);
	if (ret != SD_RES_SUCCESS) {
		api_new_vdi_error(req, name, ret);
		return;
	}
	if (!uuid_is_null(uuid)) {
		ret = sd_write_object(vid_to_vdi_oid(vid), (char *)uuid,
				      sizeof(uuid),
				      offsetof(struct sd_inode_header, uuid),
				      false);
		if (ret != SD_RES_SUCCESS) {
			api_errorf(req, INTERNAL_SERVER_ERROR, "VDI %"PRIx32
				   " is created, but setting its UUID failed: "
				   "%s", vid, sd_strerror(ret));
			return;
		}
	}
	if (prealloc) {
		ret = api_fill_vdi(vid, NULL, DIV_ROUND_UP(size, object_size),
				   true);
		if (ret != SD_RES_SUCCESS) {
			api_errorf(req, INTERNAL_SERVER_ERROR, "VDI %"PRIx32
				   " is created, but preallocating its objects "
				   "failed: %s", vid, sd_strerror(ret));
			return;
		}
	}
	obj = json_object_new_object();
	JSON_ADD_STRING(obj, "name", name);
	json_add_u32(obj, "vdi_id", vid);
	api_reply(req, CREATED, obj);
}

static void api_delete_vdi(struct http_request *req, char **segs,
			   struct json_object *body)
{
	static const char * const params[] = { "snapshot", "acl", NULL };
	char tag[SD_MAX_VDI_TAG_LEN];
	struct sd_inode_header *h;
	uint32_t snapid, acl, vid;
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_snapshot(req, body, false, &snapid, tag) ||
	    !api_param_acl(req, body, "acl", false, &acl))
		return;
	h = xmalloc(SD_INODE_HEADER_SIZE);
	if (!api_open_vdi(req, segs[1], snapid, tag, acl, &vid, h))
		goto out;
	if (vdi_is_acl(h)) {
		api_errorf(req, CONFLICT, "'%s' is an ACL, see /acls", segs[1]);
		goto out;
	}
	ret = api_delete_vdi_objs(segs[1], snapid, tag, acl, vid, h);
	if (ret != SD_RES_SUCCESS)
		api_vdi_error(req, segs[1], ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
out:
	free(h);
}

/* Whether the VDI 'vid' has data objects of its own, in '*own' */
static int api_has_own_objects(uint32_t vid, const struct sd_inode_header *h,
			       bool *own)
{
	uint32_t nr = count_data_objs(h), *index;
	int ret;

	*own = false;
	if (!nr)
		return SD_RES_SUCCESS;
	index = xmalloc(nr * sizeof(*index));
	ret = sd_read_object(vid_to_vdi_oid(vid), (char *)index,
			     nr * sizeof(*index),
			     offsetof(struct sd_inode, data_vdi_id));
	for (uint32_t i = 0; ret == SD_RES_SUCCESS && i < nr; i++)
		if (index[i] == vid) {
			*own = true;
			break;
		}
	free(index);
	return ret;
}

static void api_post_vdi_snapshot(struct http_request *req, char **segs,
				  struct json_object *body)
{
	static const char * const params[] = {
		"tag", "reduce_identical", "acl", NULL,
	};
	char tag[SD_MAX_VDI_TAG_LEN] = {};
	struct sd_inode_header *h = NULL;
	uint32_t acl, vid, new_vid;
	struct json_object *obj;
	bool reduce, own;
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param(req, body, "tag", json_type_string, false, &obj) ||
	    !api_param_bool(req, body, "reduce_identical", &reduce) ||
	    !api_param_acl(req, body, "acl", true, &acl))
		return;
	if (obj) {
		const char *s = json_object_get_string(obj);

		/* dog takes a number for a snapshot id, not a tag */
		if (!*s || strlen(s) >= SD_MAX_VDI_TAG_LEN ||
		    strspn(s, "0123456789") == strlen(s)) {
			api_errorf(req, BAD_REQUEST, "Parameter 'tag' must "
				   "have 1 to %d characters, and not only "
				   "digits", SD_MAX_VDI_TAG_LEN - 1);
			return;
		}
		pstrcpy(tag, sizeof(tag), s);
	}

	/* With a tag, the lookup finds a snapshot which has it already */
	ret = api_find_vdi(segs[1], 0, tag, acl, &vid);
	if (ret == SD_RES_SUCCESS && tag[0]) {
		api_errorf(req, CONFLICT, "VDI '%s' has a snapshot '%s' already",
			   segs[1], tag);
		return;
	}
	if (ret == SD_RES_NO_TAG)
		ret = api_find_vdi(segs[1], 0, NULL, acl, &vid);
	if (ret != SD_RES_SUCCESS) {
		api_vdi_error(req, segs[1], ret);
		return;
	}
	h = xmalloc(SD_INODE_HEADER_SIZE);
	ret = sd_read_object(vid_to_vdi_oid(vid), (char *)h,
			     SD_INODE_HEADER_SIZE, 0);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		goto out;
	}
	if (!api_is_data_vdi(req, segs[1], h))
		goto out;
	if (sd_store_policy_is_hyper(h)) {
		api_error(req, CONFLICT, "Snapshots of hypervolumes are not "
			  "supported");
		goto out;
	}
	if (reduce) {
		ret = api_has_own_objects(vid, h, &own);
		if (ret != SD_RES_SUCCESS) {
			api_sd_error(req, ret);
			goto out;
		}
		if (!own) {
			/* nothing changed since the last snapshot */
			api_reply_buf(req, NO_CONTENT, "application/json",
				      NULL, 0);
			goto out;
		}
	}

	ret = sd_write_object(vid_to_vdi_oid(vid), tag, SD_MAX_VDI_TAG_LEN,
			      offsetof(struct sd_inode_header, tag), false);
	if (ret == SD_RES_SUCCESS)
		ret = api_new_data_vdi(segs[1], h->vdi_size, vid, acl, true,
				       h->nr_copies, h->copy_policy,
				       h->store_policy, h->block_size_shift,
				       &new_vid);
	if (ret != SD_RES_SUCCESS) {
		api_vdi_error(req, segs[1], ret);
		goto out;
	}
	obj = json_object_new_object();
	JSON_ADD_STRING(obj, "name", segs[1]);
	json_add_u32(obj, "vdi_id", new_vid);
	json_add_u32(obj, "snapshot_vdi_id", vid);
	json_add_u32(obj, "snapid", h->snap_id);
	if (tag[0])
		JSON_ADD_STRING(obj, "tag", tag);
	api_reply(req, CREATED, obj);
out:
	free(h);
}

static void api_post_vdi_clone(struct http_request *req, char **segs,
			       struct json_object *body)
{
	static const char * const params[] = {
		"name", "snapshot", "prealloc", "no_share", "acl", NULL,
	};
	char tag[SD_MAX_VDI_TAG_LEN];
	uint32_t snapid, acl, base_vid, new_vid;
	struct sd_inode *inode = NULL;
	bool prealloc, no_share;
	struct json_object *obj;
	const char *name;
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_name(req, body, "name", SD_MAX_VDI_LEN, &name) ||
	    api_refuse_internal_vdi(req, name) ||
	    !api_param_snapshot(req, body, true, &snapid, tag) ||
	    !api_param_bool(req, body, "prealloc", &prealloc) ||
	    !api_param_bool(req, body, "no_share", &no_share) ||
	    !api_param_acl(req, body, "acl", true, &acl))
		return;
	inode = xmalloc(sizeof(*inode));
	if (!api_open_vdi(req, segs[1], snapid, tag, acl, &base_vid,
			  &inode->header))
		goto out;
	if (!api_is_data_vdi(req, segs[1], &inode->header))
		goto out;
	if (!vdi_is_snapshot(&inode->header)) {
		api_error(req, BAD_REQUEST, "Only snapshots can be cloned");
		goto out;
	}
	if (no_share || prealloc) {
		/* the data index to copy, a B-tree needs all of it */
		ret = sd_read_object(vid_to_vdi_oid(base_vid),
				     (char *)inode + SD_INODE_HEADER_SIZE,
				     sizeof(*inode) - SD_INODE_HEADER_SIZE,
				     SD_INODE_HEADER_SIZE);
		if (ret != SD_RES_SUCCESS) {
			api_sd_error(req, ret);
			goto out;
		}
	}

	ret = api_new_data_vdi(name, inode->header.vdi_size,
			       no_share ? 0 : base_vid, acl, false,
			       inode->header.nr_copies,
			       inode->header.copy_policy,
			       inode->header.store_policy,
			       inode->header.block_size_shift, &new_vid);
	if (ret != SD_RES_SUCCESS) {
		api_new_vdi_error(req, name, ret);
		goto out;
	}
	if (no_share || prealloc) {
		/* like dog, which copies the data of the snapshot then */
		ret = api_fill_vdi(new_vid, inode,
				   count_data_objs(&inode->header), prealloc);
		if (ret != SD_RES_SUCCESS) {
			api_errorf(req, INTERNAL_SERVER_ERROR, "VDI %"PRIx32
				   " is created, but filling it failed: %s",
				   new_vid, sd_strerror(ret));
			goto out;
		}
	}
	obj = json_object_new_object();
	JSON_ADD_STRING(obj, "name", name);
	json_add_u32(obj, "vdi_id", new_vid);
	api_reply(req, CREATED, obj);
out:
	free(inode);
}

static void api_post_vdi_rollback(struct http_request *req, char **segs,
				  struct json_object *body)
{
	static const char * const params[] = {
		"snapshot", "force", "acl", NULL,
	};
	struct sd_inode_header *snap = NULL, *cur = NULL;
	uint32_t snapid, acl, base_vid, cur_vid, new_vid;
	char tag[SD_MAX_VDI_TAG_LEN];
	struct json_object *obj;
	bool force;
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_snapshot(req, body, true, &snapid, tag) ||
	    !api_param_bool(req, body, "force", &force) ||
	    !api_param_acl(req, body, "acl", true, &acl))
		return;
	snap = xmalloc(SD_INODE_HEADER_SIZE);
	cur = xmalloc(SD_INODE_HEADER_SIZE);
	if (!api_open_vdi(req, segs[1], snapid, tag, acl, &base_vid, snap) ||
	    !api_open_vdi(req, segs[1], 0, NULL, acl, &cur_vid, cur))
		goto out;
	if (!vdi_is_snapshot(snap)) {
		api_error(req, BAD_REQUEST, "Parameter 'snapshot' must name a "
			  "snapshot");
		goto out;
	}
	if (!force) {
		api_error(req, CONFLICT, "The rollback discards the changes "
			  "made since the snapshot was taken, set 'force' to "
			  "roll back anyway");
		goto out;
	}

	/*
	 * Like dog: a snapshot request based on the snapshot makes the
	 * working VDI a snapshot, and the new one takes its place, eg as a
	 * namespace of its ACL (see rebase_vdi()).  Then the old one goes.
	 */
	ret = api_new_data_vdi(segs[1], snap->vdi_size, base_vid, acl, true,
			       snap->nr_copies, snap->copy_policy,
			       snap->store_policy, snap->block_size_shift,
			       &new_vid);
	if (ret != SD_RES_SUCCESS) {
		api_vdi_error(req, segs[1], ret);
		goto out;
	}
	ret = api_delete_vdi_objs(segs[1], cur->snap_id, NULL, acl, cur_vid,
				  cur);
	if (ret != SD_RES_SUCCESS) {
		api_errorf(req, INTERNAL_SERVER_ERROR, "VDI '%s' is rolled "
			   "back, but deleting its previous state, now "
			   "snapshot %"PRIu32", failed: %s", segs[1],
			   cur->snap_id, sd_strerror(ret));
		goto out;
	}
	obj = json_object_new_object();
	JSON_ADD_STRING(obj, "name", segs[1]);
	json_add_u32(obj, "vdi_id", new_vid);
	api_reply(req, OK, obj);
out:
	free(cur);
	free(snap);
}

static void api_post_vdi_resize(struct http_request *req, char **segs,
				struct json_object *body)
{
	static const char * const params[] = { "size", "acl", NULL };
	struct sd_inode_header *h;
	uint64_t size, max_size;
	uint32_t acl, vid;
	struct sd_req hdr;
	int ret;

	BUILD_BUG_ON(offsetof(struct sd_inode_header, vdi_epoch) !=
		     offsetof(struct sd_inode_header, vdi_size) +
		     sizeof(uint64_t));
	if (!api_check_params(req, body, params) ||
	    !api_param_size(req, body, "size", &size) ||
	    !api_param_acl(req, body, "acl", false, &acl))
		return;
	h = xmalloc(SD_INODE_HEADER_SIZE);
	sd_mutex_lock(&api_inode_lock);
	if (!api_open_vdi(req, segs[1], 0, NULL, acl, &vid, h) ||
	    !api_is_data_vdi(req, segs[1], h))
		goto out;
	max_size = sd_store_policy_is_hyper(h) ? (uint64_t)SD_MAX_VDI_SIZE :
		(UINT64_C(1) << h->block_size_shift) * OLD_MAX_DATA_OBJS;
	if (size > max_size) {
		api_errorf(req, BAD_REQUEST, "The size of the VDI is limited "
			   "to %"PRIu64" bytes", max_size);
		goto out;
	}
	if (size < h->vdi_size) {
		api_error(req, BAD_REQUEST, "Shrinking VDIs is not supported");
		goto out;
	}

	/*
	 * Like dog: write vdi_size and vdi_epoch only, and tell the NVMe
	 * targets
	 */
	h->vdi_size = size;
	h->vdi_epoch++;
	ret = sd_write_object(vid_to_vdi_oid(vid), (char *)&h->vdi_size,
			      sizeof(h->vdi_size) + sizeof(h->vdi_epoch),
			      offsetof(struct sd_inode_header, vdi_size),
			      false);
	if (ret != SD_RES_SUCCESS) {
		api_write_error(req, ret);
		goto out;
	}
	sd_init_req(&hdr, SD_OP_NOTIFY_NS_CHANGE);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(vid);
	ret = exec_local_req(&hdr, &vid);
	if (ret != SD_RES_SUCCESS)
		sd_warn("failed to notify the NVMe targets of the new size of "
			"VDI %"PRIx32": %s", vid, sd_strerror(ret));
	api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
out:
	sd_mutex_unlock(&api_inode_lock);
	free(h);
}

struct vdi_family {
	const char *name;
	uint32_t vid, acl;
	bool related;		/* has a parent or children */
	uint32_t *vids;		/* of the name in the ACL */
	size_t nr_vids;
};

static void vdi_family_cb(struct sd_inode *inode, void *data)
{
	struct vdi_family *f = data;
	const struct sd_inode_header *h = &inode->header;

	if (h->vdi_id == f->vid && h->parent_vdi_id)
		f->related = true;
	if (h->parent_vdi_id == f->vid)
		f->related = true;
	if (!strcmp(h->name, f->name) && h->acl_id == f->acl) {
		f->vids = xrealloc(f->vids, (f->nr_vids + 1) *
				   sizeof(*f->vids));
		f->vids[f->nr_vids++] = h->vdi_id;
	}
}

static void api_post_vdi_alter_copy(struct http_request *req, char **segs,
				    struct json_object *body)
{
	static const char * const params[] = {
		"copies", "force", "acl", NULL,
	};
	struct vdi_family f = { .name = segs[1] };
	uint8_t copies, copy_policy;
	struct sd_inode_header *h;
	struct sd_req hdr;
	uint32_t acl;
	bool force;
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_copies(req, body, &copies, &copy_policy) ||
	    !api_param_bool(req, body, "force", &force) ||
	    !api_param_acl(req, body, "acl", false, &acl))
		return;
	if (!copies) {
		api_error(req, BAD_REQUEST, "Missing parameter 'copies'");
		return;
	}
	if (copy_policy) {
		api_error(req, BAD_REQUEST, "Changing to erasure coding is not "
			  "supported");
		return;
	}
	h = xmalloc(SD_INODE_HEADER_SIZE);
	sd_mutex_lock(&api_inode_lock);
	if (!api_open_vdi(req, segs[1], 0, NULL, acl, &f.vid, h) ||
	    !api_is_data_vdi(req, segs[1], h))
		goto out;
	if (h->copy_policy) {
		api_error(req, CONFLICT, "The VDI uses erasure coding, changing "
			  "its redundancy is not supported");
		goto out;
	}
	if (h->nr_copies == copies) {
		api_errorf(req, CONFLICT, "The number of copies is already %d",
			   copies);
		goto out;
	}
	f.acl = h->acl_id;
	ret = api_parse_vdis(false, false, vdi_family_cb, &f);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		goto out;
	}
	if (f.related) {
		api_error(req, CONFLICT, "Only a VDI without snapshots and "
			  "clones can change its redundancy, clone it with "
			  "'no_share' first");
		goto out;
	}
	if (!force) {
		api_error(req, CONFLICT, "Changing the redundancy of the VDI "
			  "triggers recovery, set 'force' to change it anyway");
		goto out;
	}

	ret = sd_write_object(vid_to_vdi_oid(f.vid), (char *)&copies,
			      sizeof(copies),
			      offsetof(struct sd_inode_header, nr_copies),
			      false);
	if (ret == SD_RES_SUCCESS) {
		sd_init_req(&hdr, SD_OP_ALTER_VDI_COPY);
		hdr.vdi_state.new_vid = f.vid;
		hdr.vdi_state.copies = copies;
		hdr.vdi_state.block_size_shift = h->block_size_shift;
		ret = exec_local_req(&hdr, NULL);
	}
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
out:
	sd_mutex_unlock(&api_inode_lock);
	free(f.vids);
	free(h);
}

static int api_alter_one_acl(uint32_t vid, uint32_t old_acl, uint32_t new_acl)
{
	struct sd_req hdr;

	sd_init_req(&hdr, SD_OP_ALTER_VDI_ACL);
	hdr.vdi_state.old_vid = vid;
	hdr.vdi_state.old_acl = old_acl;
	hdr.vdi_state.acl = new_acl;
	return exec_local_req(&hdr, NULL);
}

/*
 * Move the VDI and its snapshots to another ACL, like dog: all of them, as
 * they are looked up by name, and none if any of them is locked
 */
static void api_post_vdi_alter_acl(struct http_request *req, char **segs,
				   struct json_object *body)
{
	static const char * const params[] = { "new_acl", "acl", NULL };
	size_t len = 512 * sizeof(struct vdi_state);
	struct vdi_family f = { .name = segs[1] };
	struct vdi_state *states = NULL;
	struct json_object *obj;
	uint32_t new_acl = 0;
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	size_t i;
	int ret, nr;

	if (!api_check_params(req, body, params) ||
	    !api_param(req, body, "new_acl", json_type_string, true, &obj) ||
	    !api_param_acl(req, body, "acl", false, &f.acl))
		return;
	if (f.acl == LOCK_TYPE_ANY) {
		api_error(req, BAD_REQUEST, "Parameter 'acl' must name the "
			  "ACL the VDI is in, not 'any'");
		return;
	}
	/* 'none' drops the ACL, like for dog */
	if (strcmp(json_object_get_string(obj), "none") &&
	    !api_lookup_acl(req, json_object_get_string(obj), &new_acl, NULL))
		return;
	if (new_acl == f.acl) {
		api_error(req, CONFLICT, "The VDI is in that ACL already");
		return;
	}
	if (!api_open_vdi(req, segs[1], 0, NULL, f.acl, &f.vid, NULL))
		return;
	ret = api_parse_vdis(false, false, vdi_family_cb, &f);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		goto out;
	}
	do {
		free(states);
		states = xzalloc(len);
		sd_init_req(&hdr, SD_OP_GET_VDI_COPIES);
		hdr.data_length = len;
		ret = exec_local_req(&hdr, states);
		len *= 2;
	} while (ret == SD_RES_BUFFER_SMALL);
	if (ret != SD_RES_SUCCESS) {
		api_sd_error(req, ret);
		goto out;
	}
	nr = rsp->data_length / sizeof(*states);
	for (i = 0; i < f.nr_vids; i++) {
		int j;

		for (j = 0; j < nr; j++)
			if (states[j].vid == f.vids[i])
				break;
		if (j == nr || states[j].acl != f.acl) {
			api_errorf(req, CONFLICT, "The state of VDI %"PRIx32
				   " doesn't match its ACL", f.vids[i]);
			goto out;
		}
		if (states[j].lock_state != LOCK_STATE_UNLOCKED) {
			api_errorf(req, CONFLICT, "VDI %"PRIx32" is locked",
				   f.vids[i]);
			goto out;
		}
	}

	for (i = 0; i < f.nr_vids; i++) {
		ret = api_alter_one_acl(f.vids[i], f.acl, new_acl);
		if (ret == SD_RES_SUCCESS)
			continue;
		/* move back the ones moved already, to keep them together */
		while (i-- > 0)
			if (api_alter_one_acl(f.vids[i], new_acl, f.acl) !=
			    SD_RES_SUCCESS)
				sd_err("VDI %"PRIx32" is left behind in ACL %"
				       PRIx32, f.vids[i], new_acl);
		api_vdi_error(req, segs[1], ret);
		goto out;
	}
	api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
out:
	free(states);
	free(f.vids);
}

/* Set, or with 'value' NULL delete, an attribute of the VDI */
static void api_vdi_change_attr(struct http_request *req, char **segs,
				const char *value, bool excl, uint32_t acl)
{
	struct sheepdog_vdi_attr *vattr;
	struct sd_req hdr;
	int ret;

	if (strlen(segs[3]) >= SD_MAX_VDI_ATTR_KEY_LEN) {
		api_errorf(req, BAD_REQUEST, "A key has at most %u characters",
			   SD_MAX_VDI_ATTR_KEY_LEN - 1);
		return;
	}
	if (strlen(segs[1]) >= SD_MAX_VDI_LEN) {
		api_vdi_error(req, segs[1], SD_RES_NO_VDI);
		return;
	}
	vattr = xzalloc(sizeof(*vattr));
	pstrcpy(vattr->name, sizeof(vattr->name), segs[1]);
	pstrcpy(vattr->key, sizeof(vattr->key), segs[3]);
	sd_init_req(&hdr, SD_OP_GET_VDI_ATTR);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = SD_ATTR_OBJ_SIZE;
	hdr.vdi.acl = acl;
	if (value) {
		vattr->value_len = strlen(value);
		memcpy(vattr->value, value, vattr->value_len);
		hdr.flags |= SD_FLAG_CMD_CREAT;
		if (excl)
			hdr.flags |= SD_FLAG_CMD_EXCL;
	} else
		hdr.flags |= SD_FLAG_CMD_DEL;
	ret = exec_local_req(&hdr, vattr);
	free(vattr);
	switch (ret) {
	case SD_RES_SUCCESS:
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
		break;
	case SD_RES_VDI_EXIST:
		api_error(req, CONFLICT, "The attribute exists already");
		break;
	case SD_RES_NO_OBJ:
		api_error(req, NOT_FOUND, "No such attribute");
		break;
	default:
		api_vdi_error(req, segs[1], ret);
		break;
	}
}

static void api_put_vdi_attr(struct http_request *req, char **segs,
			     struct json_object *body)
{
	static const char * const params[] = {
		"value", "exclusive", "acl", NULL,
	};
	struct json_object *obj;
	uint32_t acl;
	bool excl;

	if (!api_check_params(req, body, params) ||
	    !api_param(req, body, "value", json_type_string, true, &obj) ||
	    !api_param_bool(req, body, "exclusive", &excl) ||
	    !api_param_acl(req, body, "acl", false, &acl))
		return;
	if (json_object_get_string_len(obj) > SD_MAX_VDI_ATTR_VALUE_LEN) {
		api_errorf(req, BAD_REQUEST, "A value has at most %u bytes",
			   SD_MAX_VDI_ATTR_VALUE_LEN);
		return;
	}
	api_vdi_change_attr(req, segs, json_object_get_string(obj), excl, acl);
}

static void api_delete_vdi_attr(struct http_request *req, char **segs,
				struct json_object *body)
{
	static const char * const params[] = { "acl", NULL };
	uint32_t acl;

	if (api_check_params(req, body, params) &&
	    api_param_acl(req, body, "acl", false, &acl))
		api_vdi_change_attr(req, segs, NULL, false, acl);
}

/* Lock the VDI, or its snapshot; the lock is held by this sheep */
static void api_post_vdi_locks(struct http_request *req, char **segs,
			       struct json_object *body)
{
	static const char * const params[] = { "snapshot", "acl", NULL };
	char buf[SD_MAX_VDI_LEN + SD_MAX_VDI_TAG_LEN] = {};
	uint32_t snapid, acl;
	struct sd_req hdr;
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_snapshot(req, body, false, &snapid,
				buf + SD_MAX_VDI_LEN) ||
	    !api_param_acl(req, body, "acl", false, &acl))
		return;
	if (strlen(segs[1]) >= SD_MAX_VDI_LEN) {
		api_vdi_error(req, segs[1], SD_RES_NO_VDI);
		return;
	}
	pstrcpy(buf, SD_MAX_VDI_LEN, segs[1]);
	sd_init_req(&hdr, SD_OP_LOCK_VDI);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(buf);
	hdr.vdi.snapid = snapid;
	hdr.vdi.acl = acl;
	ret = exec_local_req(&hdr, buf);
	if (ret != SD_RES_SUCCESS)
		api_vdi_error(req, segs[1], ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
}

/* Unlock the VDI, or its snapshot, forcibly */
static void api_delete_vdi_locks(struct http_request *req, char **segs,
				 struct json_object *body)
{
	static const char * const params[] = { "snapshot", "acl", NULL };
	char tag[SD_MAX_VDI_TAG_LEN];
	uint32_t snapid, acl, vid;
	struct sd_req hdr;
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_snapshot(req, body, false, &snapid, tag) ||
	    !api_param_acl(req, body, "acl", false, &acl) ||
	    !api_open_vdi(req, segs[1], snapid, tag, acl, &vid, NULL))
		return;
	sd_init_req(&hdr, SD_OP_RELEASE_VDI);
	hdr.vdi.base_vdi_id = vid;
	hdr.vdi.acl = acl;
	ret = exec_local_req(&hdr, NULL);
	/* what vdi_unlock() returns for a normal lock not held */
	if (ret == SD_RES_INVALID_PARMS)
		ret = SD_RES_VDI_NOT_LOCKED;
	if (ret != SD_RES_SUCCESS)
		api_vdi_error(req, segs[1], ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
}

/* Register an owner of the VDI, or of its snapshot, or unregister it */
static void api_vdi_change_owner(struct http_request *req, const char *name,
				 const char *owner, struct json_object *body,
				 bool add)
{
	char tag[SD_MAX_VDI_TAG_LEN], buf[SD_MAX_VDI_LEN] = {};
	uint32_t snapid, acl, vid;
	struct sd_req hdr;
	int ret;

	if (!api_param_snapshot(req, body, false, &snapid, tag) ||
	    !api_param_acl(req, body, "acl", false, &acl) ||
	    !api_open_vdi(req, name, snapid, tag, acl, &vid, NULL))
		return;
	pstrcpy(buf, sizeof(buf), owner);
	sd_init_req(&hdr, add ? SD_OP_REGISTER_VDI : SD_OP_UNREGISTER_VDI);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(buf);
	hdr.vdi_lock.vid = vid;
	hdr.vdi_lock.acl = acl;
	ret = exec_local_req(&hdr, buf);
	if (ret != SD_RES_SUCCESS)
		api_vdi_error(req, name, ret);
	else
		api_reply_buf(req, NO_CONTENT, "application/json", NULL, 0);
}

static void api_post_vdi_owners(struct http_request *req, char **segs,
				struct json_object *body)
{
	static const char * const params[] = {
		"owner", "snapshot", "acl", NULL,
	};
	const char *owner;

	if (api_check_params(req, body, params) &&
	    api_param_name(req, body, "owner", SD_MAX_VDI_LEN, &owner))
		api_vdi_change_owner(req, segs[1], owner, body, true);
}

static void api_delete_vdi_owner(struct http_request *req, char **segs,
				 struct json_object *body)
{
	static const char * const params[] = { "snapshot", "acl", NULL };

	if (!api_check_params(req, body, params))
		return;
	if (strlen(segs[3]) >= SD_MAX_VDI_LEN)
		api_errorf(req, BAD_REQUEST, "An owner has at most %d "
			   "characters", SD_MAX_VDI_LEN - 1);
	else
		api_vdi_change_owner(req, segs[1], segs[3], body, false);
}

#ifdef HAVE_CRYPTO
/*
 * NVMe hosts: VDIs named by the host NQN with SD_VDI_FLAG_MEMBER set, which
 * keep the TLS PSKs and DH-HMAC-CHAP keys of the host in data_vdi_id[].
 */

#define NR_HOST_KEYS (sizeof(((struct sd_inode *)0)->data_vdi_id) / \
		      sizeof(struct nvme_psk_data))

static const char * const dhchap_hash_names[] = {
	[1] = "sha256",
	[2] = "sha384",
	[3] = "sha512",
};

static const char * const dhchap_dhgroup_names[] = {
	"null", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144",
	"ffdhe8192",
};

static struct nvme_psk_data *host_keys(struct sd_inode *inode)
{
	return (struct nvme_psk_data *)inode->data_vdi_id;
}

/* The key 'psk' as JSON, like 'dog nvme psk list' and 'dhchap list' */
static struct json_object *host_key_to_json(const struct nvme_psk_data *psk,
					    bool dhchap)
{
	struct json_object *obj = json_object_new_object();
	char encoded[128];
	int len;

	JSON_ADD_STRING(obj, "protocol", psk->protocol);
	JSON_ADD_STRING(obj, "hostnqn", psk->hostnqn);
	JSON_ADD_STRING(obj, "subsysnqn", psk->subsysnqn);
	if (dhchap) {
		/* the secret representation: the key and its CRC-32 */
		uint8_t buf[sizeof(psk->key) + 4];
		uint32_t crc = strtoul(psk->digest, NULL, 16);

		memcpy(buf, psk->key, psk->key_len);
		memcpy(buf + psk->key_len, &crc, 4);
		len = base64_encode(buf, psk->key_len + 4, encoded);
	} else {
		JSON_ADD_STRING(obj, "digest", psk->digest);
		len = base64_encode(psk->key, psk->key_len, encoded);
	}
	encoded[len] = '\0';
	JSON_ADD_STRING(obj, "key", encoded);
	JSON_ADD_INT(obj, "key_len", psk->key_len);
	if (psk->dhchap_hash && psk->dhchap_hash < ARRAY_SIZE(dhchap_hash_names))
		JSON_ADD_STRING(obj, "hash",
				dhchap_hash_names[psk->dhchap_hash]);
	if ((psk->flags & NVME_PSK_FLAG_DHGROUP) &&
	    psk->dhchap_dhgroup < ARRAY_SIZE(dhchap_dhgroup_names))
		JSON_ADD_STRING(obj, "dhgroup",
				dhchap_dhgroup_names[psk->dhchap_dhgroup]);
	return obj;
}

/*
 * Read the full inode of the host 'name' into 'inode'; with 'create', the
 * host is created if it doesn't exist.  Replies and returns false on errors.
 */
static bool api_read_host(struct http_request *req, const char *name,
			  bool create, uint32_t *vid, struct sd_inode *inode)
{
	int ret = api_read_header(name, vid, &inode->header);

	if (ret == SD_RES_NO_VDI && create) {
		ret = api_new_vdi(name, SD_VDI_FLAG_MEMBER, vid);
		if (ret == SD_RES_SUCCESS)
			ret = sd_read_object(vid_to_vdi_oid(*vid),
					     (char *)inode, SD_INODE_HEADER_SIZE,
					     0);
	}
	if (ret == SD_RES_SUCCESS && !vdi_is_member(&inode->header))
		ret = SD_RES_NO_VDI;
	if (ret == SD_RES_SUCCESS)
		ret = sd_read_object(vid_to_vdi_oid(*vid), (char *)inode,
				     sizeof(*inode), 0);
	if (ret == SD_RES_NO_VDI)
		api_errorf(req, NOT_FOUND, "No such host '%s'", name);
	else if (ret != SD_RES_SUCCESS)
		api_sd_error(req, ret);
	return ret == SD_RES_SUCCESS;
}

/* Write the key 'psk' of the host inode back, which isn't a data VID */
static int api_write_host_key(uint32_t vid, struct sd_inode *inode,
			      struct nvme_psk_data *psk)
{
	return sd_write_object_fwd(vid_to_vdi_oid(vid), (char *)psk,
				   sizeof(*psk), (char *)psk - (char *)inode,
				   false, SD_FLAG_CMD_NO_REFCNT);
}

struct host_list_data {
	struct json_object *arr;
};

static void host_list_cb(struct sd_inode *inode, void *data)
{
	struct host_list_data *d = data;
	struct sd_inode *full;
	struct nvme_psk_data *psk;
	struct json_object *obj;
	int nr_psks = 0, nr_dhchap = 0;

	if (!vdi_is_member(&inode->header))
		return;
	/* the keys are no index, api_parse_vdis() doesn't read them all */
	full = xmalloc(sizeof(*full));
	if (sd_read_object(vid_to_vdi_oid(inode->header.vdi_id), (char *)full,
			   sizeof(*full), 0) != SD_RES_SUCCESS) {
		sd_err("failed to read host %s", inode->header.name);
		free(full);
		return;
	}
	psk = host_keys(full);
	for (size_t i = 0; i < NR_HOST_KEYS && psk[i].protocol[0]; i++) {
		if (!strncmp(psk[i].protocol, "DHHC-", 5))
			nr_dhchap++;
		else if (!strncmp(psk[i].protocol, "NVMe", 4))
			nr_psks++;
	}
	obj = json_object_new_object();
	JSON_ADD_STRING(obj, "hostnqn", inode->header.name);
	json_add_u32(obj, "vdi_id", inode->header.vdi_id);
	JSON_ADD_INT(obj, "nr_psks", nr_psks);
	JSON_ADD_INT(obj, "nr_dhchap_keys", nr_dhchap);
	json_object_array_add(d->arr, obj);
	free(full);
}

static void api_get_hosts(struct http_request *req, char **segs)
{
	struct host_list_data d = { .arr = json_object_new_array() };
	int ret = api_parse_vdis(false, false, host_list_cb, &d);

	if (ret != SD_RES_SUCCESS) {
		json_object_put(d.arr);
		api_sd_error(req, ret);
	} else
		api_reply(req, OK, d.arr);
}

/* GET .../psks and .../dhchap: the keys of the host */
static void api_get_host_keys(struct http_request *req, char **segs)
{
	struct sd_inode *inode = xmalloc(sizeof(*inode));
	bool dhchap = !strcmp(segs[3], "dhchap");
	const char *protocol = dhchap ? "DHHC" : "NVMe";
	struct nvme_psk_data *psk = host_keys(inode);
	struct json_object *arr;
	uint32_t vid;

	if (!api_read_host(req, segs[2], false, &vid, inode))
		goto out;
	arr = json_object_new_array();
	for (size_t i = 0; i < NR_HOST_KEYS && psk[i].protocol[0]; i++)
		if (!strncmp(psk[i].protocol, protocol, 4))
			json_object_array_add(arr,
					      host_key_to_json(&psk[i], dhchap));
	api_reply(req, OK, arr);
out:
	free(inode);
}

/* Import a TLS PSK in the interchange format, like 'dog nvme psk import' */
static void api_post_host_psks(struct http_request *req, char **segs,
			       struct json_object *body)
{
	static const char * const params[] = { "acl", "key", NULL };
	unsigned char *configured = NULL, *retained = NULL;
	char *identity = NULL, *id, *protocol, *subsysnqn, *digest;
	const char *aclname, *key, *hostnqn = segs[2];
	struct nvme_psk_data *psk, *slot = NULL;
	struct sd_inode *inode = NULL;
	unsigned char version, hmac;
	size_t key_len;
	uint32_t acl, vid;
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_name(req, body, "acl", SD_MAX_VDI_LEN, &aclname) ||
	    !api_param_name(req, body, "key", 256, &key) ||
	    !api_lookup_acl(req, aclname, &acl, NULL))
		return;
	if (nvme_import_tls_key(key, &version, &hmac, &key_len,
				&configured) < 0 || key_len > sizeof(psk->key)) {
		api_error(req, BAD_REQUEST, "Invalid TLS PSK");
		goto out;
	}
	ret = nvme_derive_tls_key(hostnqn, aclname, 1, hmac, configured,
				  key_len, &identity, &retained);
	id = identity;
	/* "<protocol> <hostnqn> <subsysnqn> <digest>" */
	if (ret < 0 || !id || !(protocol = strsep(&id, " ")) ||
	    !strsep(&id, " ") || !(subsysnqn = strsep(&id, " ")) ||
	    !(digest = strsep(&id, " ")) ||
	    strlen(protocol) >= sizeof(psk->protocol) ||
	    strlen(subsysnqn) >= sizeof(psk->subsysnqn) ||
	    strlen(digest) >= sizeof(psk->digest)) {
		api_error(req, BAD_REQUEST, "Failed to derive the TLS PSK");
		goto out;
	}

	inode = xmalloc(sizeof(*inode));
	sd_mutex_lock(&api_inode_lock);
	if (!api_read_host(req, hostnqn, true, &vid, inode))
		goto unlock;
	psk = host_keys(inode);
	for (size_t i = 0; i < NR_HOST_KEYS; i++) {
		if (!psk[i].protocol[0]) {
			slot = &psk[i];
			break;
		}
		if (!strcmp(psk[i].protocol, protocol) &&
		    !strcmp(psk[i].subsysnqn, subsysnqn) &&
		    !strcmp(psk[i].digest, digest)) {
			api_error(req, CONFLICT, "The host has this PSK "
				  "already");
			goto unlock;
		}
	}
	if (!slot) {
		api_errorf(req, CONFLICT, "All %zu keys of the host are in use",
			   NR_HOST_KEYS);
		goto unlock;
	}
	memset(slot, 0, sizeof(*slot));
	pstrcpy(slot->protocol, sizeof(slot->protocol), protocol);
	pstrcpy(slot->subsysnqn, sizeof(slot->subsysnqn), subsysnqn);
	pstrcpy(slot->digest, sizeof(slot->digest), digest);
	memcpy(slot->key, retained, key_len);
	slot->key_len = key_len;
	slot->hash_len = key_len;
	slot->digest_len = strlen(digest);
	ret = api_write_host_key(vid, inode, slot);
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply(req, CREATED, host_key_to_json(slot, false));
unlock:
	sd_mutex_unlock(&api_inode_lock);
out:
	free(inode);
	free(identity);
	free(retained);
	free(configured);
}

/*
 * Import a DH-HMAC-CHAP secret "DHHC-1:<hmac>:<base64 key and CRC>:", like
 * 'dog nvme dhchap import'; with 'ctrl_key' it is the key of the controller.
 */
static void api_post_host_dhchap(struct http_request *req, char **segs,
				 struct json_object *body)
{
	static const char * const params[] = {
		"acl", "key", "ctrl_key", "force", NULL,
	};
	const char *aclname, *key, *hostnqn, *subsysnqn;
	unsigned char decoded[128];
	struct nvme_psk_data *psk, *slot = NULL;
	struct sd_inode *inode = NULL;
	size_t expected_len, len;
	uint32_t crc, key_crc, acl, vid;
	unsigned char hmac;
	bool ctrl_key, force, replace = false;
	char digest[9];
	int ret;

	if (!api_check_params(req, body, params) ||
	    !api_param_name(req, body, "acl", SD_MAX_VDI_LEN, &aclname) ||
	    !api_param_name(req, body, "key", 128, &key) ||
	    !api_param_bool(req, body, "ctrl_key", &ctrl_key) ||
	    !api_param_bool(req, body, "force", &force) ||
	    !api_lookup_acl(req, aclname, &acl, NULL))
		return;
	if (sscanf(key, "DHHC-1:%02hhx:", &hmac) != 1)
		goto invalid;
	switch (hmac) {
	case NVME_HMAC_ALG_NONE:
		expected_len = 0;
		break;
	case NVME_HMAC_ALG_SHA2_256:
		expected_len = 32;
		break;
	case NVME_HMAC_ALG_SHA2_384:
		expected_len = 48;
		break;
	case NVME_HMAC_ALG_SHA2_512:
		expected_len = 64;
		break;
	default:
		goto invalid;
	}
	len = strlen(key);
	if (len < 11 || key[len - 1] != ':' || (len - 11) * 3 / 4 >
	    sizeof(decoded))
		goto invalid;
	ret = base64_decode(key + 10, len - 11, decoded);
	/* 32, 48 or 64 bytes of key and the CRC */
	if (ret < 36 || ret > (int)sizeof(psk->key) + 4)
		goto invalid;
	len = ret - 4;
	if (expected_len && len != expected_len)
		goto invalid;
	crc = crc32(crc32(0L, NULL, 0), decoded, len);
	key_crc = decoded[len] | (uint32_t)decoded[len + 1] << 8 |
		(uint32_t)decoded[len + 2] << 16 |
		(uint32_t)decoded[len + 3] << 24;
	if (crc != key_crc)
		goto invalid;
	snprintf(digest, sizeof(digest), "%08x", crc);

	hostnqn = ctrl_key ? aclname : segs[2];
	subsysnqn = ctrl_key ? segs[2] : aclname;
	inode = xmalloc(sizeof(*inode));
	sd_mutex_lock(&api_inode_lock);
	if (!api_read_host(req, segs[2], true, &vid, inode))
		goto unlock;
	/* sheep only uses the first key of a host for a subsystem */
	psk = host_keys(inode);
	for (size_t i = 0; i < NR_HOST_KEYS; i++) {
		if (!psk[i].protocol[0]) {
			slot = &psk[i];
			break;
		}
		if (!strncmp(psk[i].protocol, "DHHC-", 5) &&
		    !strcmp(psk[i].hostnqn, hostnqn) &&
		    !strcmp(psk[i].subsysnqn, subsysnqn)) {
			if (!force) {
				api_error(req, CONFLICT, "The host has a key "
					  "for the ACL already, set 'force' to "
					  "replace it");
				goto unlock;
			}
			slot = &psk[i];
			replace = true;
			break;
		}
	}
	if (!slot) {
		api_errorf(req, CONFLICT, "All %zu keys of the host are in use",
			   NR_HOST_KEYS);
		goto unlock;
	}
	if (replace) {
		/* keep the hash and the DH group set for the key */
		uint8_t dhchap_hash = slot->dhchap_hash;
		uint8_t dhchap_dhgroup = slot->dhchap_dhgroup;
		uint8_t flags = slot->flags & NVME_PSK_FLAG_DHGROUP;

		memset(slot, 0, sizeof(*slot));
		slot->dhchap_hash = dhchap_hash;
		slot->dhchap_dhgroup = dhchap_dhgroup;
		slot->flags = flags;
	} else
		memset(slot, 0, sizeof(*slot));
	memcpy(slot->protocol, key, 9);
	pstrcpy(slot->hostnqn, sizeof(slot->hostnqn), hostnqn);
	pstrcpy(slot->subsysnqn, sizeof(slot->subsysnqn), subsysnqn);
	pstrcpy(slot->digest, sizeof(slot->digest), digest);
	memcpy(slot->key, decoded, len);
	slot->key_len = len;
	slot->digest_len = strlen(digest);
	ret = api_write_host_key(vid, inode, slot);
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply(req, replace ? OK : CREATED,
			  host_key_to_json(slot, true));
unlock:
	sd_mutex_unlock(&api_inode_lock);
	free(inode);
	return;
invalid:
	api_error(req, BAD_REQUEST, "Invalid DH-HMAC-CHAP secret");
}

static int lookup_name(const char * const *names, size_t nr, const char *name)
{
	char buf[16];

	/* 'hmac(sha256)' like a kernel target, too */
	if (sscanf(name, "hmac(%15[^)])", buf) == 1)
		name = buf;
	for (size_t i = 0; i < nr; i++)
		if (names[i] && !strcmp(names[i], name))
			return i;
	return -1;
}

/*
 * Set the hash and the DH group the controller selects when the host
 * authenticates to the ACL, like 'dog nvme dhchap set'.
 */
static void api_put_host_dhchap(struct http_request *req, char **segs,
				struct json_object *body)
{
	static const char * const params[] = { "hash", "dhgroup", NULL };
	struct json_object *hash_obj, *group_obj;
	struct sd_inode *inode;
	struct nvme_psk_data *psk, *slot = NULL;
	int hash = 0, dhgroup = -1, ret;
	uint32_t vid;

	if (!api_check_params(req, body, params) ||
	    !api_param(req, body, "hash", json_type_string, false,
		       &hash_obj) ||
	    !api_param(req, body, "dhgroup", json_type_string, false,
		       &group_obj))
		return;
	if (!hash_obj && !group_obj) {
		api_error(req, BAD_REQUEST, "Set 'hash' or 'dhgroup'");
		return;
	}
	if (hash_obj) {
		hash = lookup_name(dhchap_hash_names,
				   ARRAY_SIZE(dhchap_hash_names),
				   json_object_get_string(hash_obj));
		if (hash <= 0) {
			api_error(req, BAD_REQUEST, "Parameter 'hash' must be "
				  "sha256, sha384 or sha512");
			return;
		}
	}
	if (group_obj) {
		dhgroup = lookup_name(dhchap_dhgroup_names,
				      ARRAY_SIZE(dhchap_dhgroup_names),
				      json_object_get_string(group_obj));
		if (dhgroup < 0) {
			api_error(req, BAD_REQUEST, "Parameter 'dhgroup' must "
				  "be null, ffdhe2048, ffdhe3072, ffdhe4096, "
				  "ffdhe6144 or ffdhe8192");
			return;
		}
	}
	inode = xmalloc(sizeof(*inode));
	sd_mutex_lock(&api_inode_lock);
	if (!api_read_host(req, segs[2], false, &vid, inode))
		goto out;
	psk = host_keys(inode);
	for (size_t i = 0; i < NR_HOST_KEYS && psk[i].protocol[0]; i++)
		if (!strncmp(psk[i].protocol, "DHHC-", 5) &&
		    !strcmp(psk[i].hostnqn, segs[2]) &&
		    !strcmp(psk[i].subsysnqn, segs[4])) {
			slot = &psk[i];
			break;
		}
	if (!slot) {
		api_error(req, NOT_FOUND, "The host has no DH-HMAC-CHAP key "
			  "for the ACL");
		goto out;
	}
	if (hash)
		slot->dhchap_hash = hash;
	if (dhgroup >= 0) {
		slot->dhchap_dhgroup = dhgroup;
		slot->flags |= NVME_PSK_FLAG_DHGROUP;
	}
	ret = api_write_host_key(vid, inode, slot);
	if (ret != SD_RES_SUCCESS)
		api_write_error(req, ret);
	else
		api_reply(req, OK, host_key_to_json(slot, true));
out:
	sd_mutex_unlock(&api_inode_lock);
	free(inode);
}
#endif /* HAVE_CRYPTO */

/*
 * Authentication: the write endpoints, and all of /acls and /nvme, need a
 * user of SD_USERS_VDI ('dog cluster user add') with HTTP Basic
 * authentication.  sheep checks the password itself, a server in front of
 * it only has to pass the Authorization header on.
 */

#define API_REALM "Sheepdog admin API"

/* A setting for crypt_r() if the user doesn't exist, taking as long */
#define API_DUMMY_SETTING "$6$sheepdogsheepdo$"

static void api_auth_error(struct http_request *req, enum http_status status,
			   const char *msg)
{
	struct json_object *obj = json_object_new_object();
	const char *str;

	JSON_ADD_STRING(obj, "error", msg);
	str = json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PLAIN);
	req->data_length = strlen(str);
	http_response_header_extra(req, status, "application/json",
				   status == UNAUTHORIZED ?
				   "WWW-Authenticate: Basic realm=\""
				   API_REALM "\"\r\n" : NULL);
	http_request_write(req, str, strlen(str));
	json_object_put(obj);
}

/* Compare without returning early on the first difference */
static bool api_secure_streq(const char *a, const char *b)
{
	size_t la = strlen(a), lb = strlen(b);
	unsigned char diff = la != lb;

	for (size_t i = 0; i < la && i < lb; i++)
		diff |= a[i] ^ b[i];
	return !diff;
}

/* Read the users into 'users'; returns their number, or -SD_RES_* */
static int api_read_users(struct sd_user *users)
{
	struct sd_inode_header *h = xmalloc(SD_INODE_HEADER_SIZE);
	uint32_t vid;
	int ret, nr = 0;

	ret = api_read_header(SD_USERS_VDI, &vid, h);
	if (ret == SD_RES_SUCCESS && !vdi_is_users(h))
		ret = SD_RES_NO_VDI;
	free(h);
	if (ret == SD_RES_NO_VDI)
		return 0;
	if (ret == SD_RES_SUCCESS)
		ret = sd_read_object(vid_to_vdi_oid(vid), (char *)users,
				     SD_MAX_USERS * sizeof(*users),
				     data_vid_offset(0));
	if (ret != SD_RES_SUCCESS)
		return -ret;
	for (int i = 0; i < SD_MAX_USERS; i++) {
		users[i].hash[sizeof(users[i].hash) - 1] = '\0';
		if (users[i].name[0])
			nr++;
	}
	return nr;
}

/* Check the credentials of 'req'; replies and returns false if they fail */
static bool api_authenticate(struct http_request *req)
{
	const char *auth = FCGX_GetParam("HTTP_AUTHORIZATION", req->fcgx.envp);
	struct sd_user *users = xzalloc(SD_MAX_USERS * sizeof(*users));
	struct crypt_data *cd = NULL;
	const char *hash;
	char cred[256], *pass;
	int nr, len, idx = -1;
	bool ok = false;

	nr = api_read_users(users);
	if (nr < 0) {
		api_sd_error(req, -nr);
		goto out;
	}
	if (nr == 0) {
		api_auth_error(req, FORBIDDEN, "No users are configured, add "
			       "one with 'dog cluster user add'");
		goto out;
	}
	if (!auth || strncasecmp(auth, "Basic ", 6)) {
		api_auth_error(req, UNAUTHORIZED, "Authentication required");
		goto out;
	}
	auth += 6;
	while (*auth == ' ')
		auth++;
	len = strlen(auth);
	if (len == 0 || len > (int)(sizeof(cred) - 1) / 3 * 4 ||
	    (len = base64_decode(auth, len, (unsigned char *)cred)) <= 0 ||
	    len >= (int)sizeof(cred)) {
		api_auth_error(req, UNAUTHORIZED, "Invalid credentials");
		goto out;
	}
	cred[len] = '\0';
	pass = strchr(cred, ':');
	if (!pass) {
		api_auth_error(req, UNAUTHORIZED, "Invalid credentials");
		goto wipe;
	}
	*pass++ = '\0';
	for (int i = 0; i < SD_MAX_USERS; i++)
		if (users[i].name[0] && strlen(cred) < SD_MAX_USER_LEN &&
		    !strncmp(users[i].name, cred, SD_MAX_USER_LEN)) {
			idx = i;
			break;
		}
	cd = xzalloc(sizeof(*cd));
	hash = crypt_r(pass, idx >= 0 ? users[idx].hash : API_DUMMY_SETTING,
		       cd);
	ok = idx >= 0 && hash && hash[0] != '*' &&
		api_secure_streq(hash, users[idx].hash);
	if (ok)
		sd_debug("user %s: %s", cred, str_http_req(req));
	else
		api_auth_error(req, UNAUTHORIZED, "Invalid user or password");
	memset(cd, 0, sizeof(*cd));
	free(cd);
wipe:
	memset(cred, 0, sizeof(cred));
out:
	free(users);
	return ok;
}

/* Whether the request needs a user: writes, and anything about ACLs or keys */
static bool api_needs_auth(const struct http_request *req, char **segs)
{
	return req->opcode != HTTP_GET ||
		(segs[0] && (!strcmp(segs[0], "acls") ||
			     !strcmp(segs[0], "nvme")));
}

static void api_get_index(struct http_request *req, char **segs);

static void api_get_openapi(struct http_request *req, char **segs)
{
	api_reply_buf(req, OK, "application/json", openapi_doc,
		      sizeof(openapi_doc) - 1);
}

/* Routing */

#define ANY "*"		/* a path segment matching anything */

typedef void (*api_write_fn)(struct http_request *req, char **segs,
			     struct json_object *body);

struct api_route {
	const char *segs[API_MAX_SEGS];	/* below API_PATH */
	void (*get)(struct http_request *req, char **segs);
	api_write_fn put;
	api_write_fn post;
	api_write_fn del;
};

/* The first match wins: fixed segments go before ANY in the same place */
static const struct api_route api_routes[] = {
	{ { NULL }, api_get_index },	/* the root of the API */
	{ { "docs" }, api_get_openapi },
	{ { "nodes" }, api_get_node_list },
	{ { "nodes", "info" }, api_get_node_info },
	{ { "nodes", "recovery" }, api_get_node_recovery },
	{ { "nodes", ANY, "md" }, api_get_node_md },
	{ { "nodes", ANY, "md", "plug" }, .post = api_post_node_md },
	{ { "nodes", ANY, "md", "unplug" }, .post = api_post_node_md },
	{ { "nodes", ANY, "loglevel" }, api_get_node_loglevel,
	  .put = api_put_node_loglevel },
	{ { "nodes", ANY, "stat" }, api_get_node_stat },
	{ { "nodes", ANY, "recovery-throttle" }, api_get_node_throttle,
	  .put = api_put_node_throttle },
	{ { "nodes", ANY, "vnodes" }, .put = api_put_node_vnodes },
	{ { "nodes", ANY, "kill" }, .post = api_post_node_kill },
	{ { "nodes", ANY, "reset" }, .post = api_post_node_reset },
	{ { "loglevels" }, api_get_loglevels },
	{ { "cluster" }, api_get_cluster },
	{ { "cluster", "format" }, .post = api_post_cluster_format },
	{ { "cluster", "shutdown" }, .post = api_post_cluster_shutdown },
	{ { "cluster", "recover", "force" }, .post = api_post_cluster_recover },
	{ { "cluster", "recover", "enable" }, .post = api_post_cluster_recover },
	{ { "cluster", "recover", "disable" },
	  .post = api_post_cluster_recover },
	{ { "cluster", "reweight" }, .post = api_post_cluster_reweight },
	{ { "cluster", "alter-copy" }, .post = api_post_cluster_alter_copy },
	{ { "vdis" }, api_get_vdis, .post = api_post_vdis },
	{ { "vdis", ANY }, api_get_vdis, .del = api_delete_vdi },
	{ { "vdis", ANY, "attrs", ANY }, api_get_vdi_attr,
	  .put = api_put_vdi_attr, .del = api_delete_vdi_attr },
	{ { "vdis", ANY, "locks" }, api_get_vdi_locks,
	  .post = api_post_vdi_locks, .del = api_delete_vdi_locks },
	{ { "vdis", ANY, "owners" }, .post = api_post_vdi_owners },
	{ { "vdis", ANY, "owners", ANY }, .del = api_delete_vdi_owner },
	{ { "vdis", ANY, "snapshot" }, .post = api_post_vdi_snapshot },
	{ { "vdis", ANY, "clone" }, .post = api_post_vdi_clone },
	{ { "vdis", ANY, "rollback" }, .post = api_post_vdi_rollback },
	{ { "vdis", ANY, "resize" }, .post = api_post_vdi_resize },
	{ { "vdis", ANY, "alter-copy" }, .post = api_post_vdi_alter_copy },
	{ { "vdis", ANY, "alter-acl" }, .post = api_post_vdi_alter_acl },
	{ { "vdi-tree" }, api_get_vdi_tree },
	{ { "locks" }, api_get_locks },
	{ { "acls" }, api_get_acls, .post = api_post_acls },
	{ { "acls", ANY }, api_get_acls, .del = api_delete_acl },
	{ { "acls", ANY, "vdis" }, .post = api_post_acl_vdis },
	{ { "acls", ANY, "vdis", ANY }, .del = api_delete_acl_vdi },
	{ { "acls", ANY, "members" }, .post = api_post_acl_members },
	{ { "acls", ANY, "members", ANY }, .del = api_delete_acl_member },
	{ { "acls", ANY, "owners" }, api_get_acl_owners,
	  .post = api_post_acl_owners },
	{ { "acls", ANY, "owners", ANY }, .del = api_delete_acl_owner },
	{ { "acls", ANY, "deny" }, .post = api_post_acl_deny },
	{ { "acls", ANY, "allow" }, .post = api_post_acl_deny },
#ifdef HAVE_CRYPTO
	{ { "nvme", "hosts" }, api_get_hosts },
	{ { "nvme", "hosts", ANY, "psks" }, api_get_host_keys,
	  .post = api_post_host_psks },
	{ { "nvme", "hosts", ANY, "dhchap" }, api_get_host_keys,
	  .post = api_post_host_dhchap },
	{ { "nvme", "hosts", ANY, "dhchap", ANY }, .put = api_put_host_dhchap },
#endif
};

/* The list of the top level endpoints, the first segments of the routes */
static void api_get_index(struct http_request *req, char **segs)
{
	struct json_object *arr = json_object_new_array();

	for (size_t i = 0; i < ARRAY_SIZE(api_routes); i++) {
		const char *name = api_routes[i].segs[0];
		size_t j;

		if (!name)
			continue;
		for (j = 0; j < i; j++)
			if (api_routes[j].segs[0] &&
			    !strcmp(api_routes[j].segs[0], name))
				break;
		if (j == i)
			json_object_array_add(arr,
					      json_object_new_string(name));
	}
	api_reply(req, OK, arr);
}

static bool api_route_match(const struct api_route *r, char **segs)
{
	for (int i = 0; i < API_MAX_SEGS; i++) {
		if (!r->segs[i] || !segs[i])
			return !r->segs[i] && !segs[i];
		if (strcmp(r->segs[i], ANY) && strcmp(r->segs[i], segs[i]))
			return false;
	}
	return true;
}

static void api_handle_request(struct http_request *req)
{
	const char *path = http_strip_prefix(req->uri);
	char *segs[API_MAX_SEGS + 2] = {};
	int nr;

	if (!path)
		/* not for us, req->status stays UNKNOWN */
		return;
	nr = split_path(path, ARRAY_SIZE(segs), segs);
	if (nr == 0 || strcmp(segs[0], API_PATH))
		goto out;

	sd_debug("%s", str_http_req(req));
	if (nr == ARRAY_SIZE(segs)) {
		api_error(req, NOT_FOUND, "No such resource");
		goto out;
	}
	for (size_t i = 0; i < ARRAY_SIZE(api_routes); i++) {
		const struct api_route *r = &api_routes[i];
		api_write_fn write = NULL;
		struct json_object *body;

		if (!api_route_match(r, segs + 1))
			continue;
		if (req->opcode == HTTP_PUT)
			write = r->put;
		else if (req->opcode == HTTP_POST)
			write = r->post;
		else if (req->opcode == HTTP_DELETE)
			write = r->del;
		if (!write && !(req->opcode == HTTP_GET && r->get)) {
			api_error(req, METHOD_NOT_ALLOWED,
				  "Method not allowed");
			goto out;
		}
		if (api_needs_auth(req, segs + 1) && !api_authenticate(req))
			goto out;
		if (!write) {
			r->get(req, segs + 1);
			goto out;
		}
		/* all writes below /vdis/{vdi} change that VDI */
		if (!strcmp(segs[1], "vdis") && segs[2] &&
		    api_refuse_internal_vdi(req, segs[2]))
			goto out;
		body = api_read_body(req);
		if (body) {
			write(req, segs + 1, body);
			json_object_put(body);
		}
		goto out;
	}
	api_error(req, NOT_FOUND, "No such resource");
out:
	for (size_t i = 0; i < ARRAY_SIZE(segs); i++)
		free(segs[i]);
}

static int api_init(const char *option)
{
	return 0;
}

static struct http_driver hdrv_api = {
	.name	= "api",

	.init	= api_init,
	.head	= api_handle_request,
	.get	= api_handle_request,
	.put	= api_handle_request,
	.post	= api_handle_request,
	.delete	= api_handle_request,
};

hdrv_register(hdrv_api);
