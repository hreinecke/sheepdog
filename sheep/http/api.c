/*
 * The administration API of sheepdog: the read-only commands of dog, as JSON
 * documents below /<prefix>/api, see openapi.json (served at
 * /<prefix>/api/docs) for their description.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#include <time.h>
#include <uuid/uuid.h>

#include "http.h"
#include "sheep_priv.h"
#include "json.h"
#include "fec.h"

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

	if (d->name && strcmp(h->name, d->name))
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

static void api_get_index(struct http_request *req, char **segs);

static void api_get_openapi(struct http_request *req, char **segs)
{
	api_reply_buf(req, OK, "application/json", openapi_doc,
		      sizeof(openapi_doc) - 1);
}

/* Routing */

#define ANY "*"		/* a path segment matching anything */

struct api_route {
	const char *segs[API_MAX_SEGS];	/* below API_PATH */
	void (*get)(struct http_request *req, char **segs);
};

/* The first match wins: fixed segments go before ANY in the same place */
static const struct api_route api_routes[] = {
	{ { NULL }, api_get_index },	/* the root of the API */
	{ { "docs" }, api_get_openapi },
	{ { "nodes" }, api_get_node_list },
	{ { "nodes", "info" }, api_get_node_info },
	{ { "nodes", "recovery" }, api_get_node_recovery },
	{ { "nodes", ANY, "md" }, api_get_node_md },
	{ { "nodes", ANY, "loglevel" }, api_get_node_loglevel },
	{ { "nodes", ANY, "stat" }, api_get_node_stat },
	{ { "nodes", ANY, "recovery-throttle" }, api_get_node_throttle },
	{ { "loglevels" }, api_get_loglevels },
	{ { "cluster" }, api_get_cluster },
	{ { "vdis" }, api_get_vdis },
	{ { "vdis", ANY }, api_get_vdis },
	{ { "vdis", ANY, "attrs", ANY }, api_get_vdi_attr },
	{ { "vdis", ANY, "locks" }, api_get_vdi_locks },
	{ { "vdi-tree" }, api_get_vdi_tree },
	{ { "locks" }, api_get_locks },
	{ { "acls" }, api_get_acls },
	{ { "acls", ANY }, api_get_acls },
	{ { "acls", ANY, "owners" }, api_get_acl_owners },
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
		if (!api_route_match(&api_routes[i], segs + 1))
			continue;
		if (req->opcode == HTTP_GET)
			api_routes[i].get(req, segs + 1);
		else
			api_error(req, METHOD_NOT_ALLOWED,
				  "Method not allowed");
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
