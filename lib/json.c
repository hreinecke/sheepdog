/*
 * Copyright (C) 2025 Hannes Reinecke, SUSE
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "sheep.h"
#include "json.h"

void node_to_json(struct sd_node *node, struct json_object *obj)
{
#ifdef HAVE_DISKVNODES
	struct json_object *disks_obj;
	int i;
#endif

	json_object_object_add(obj, "nid",
			       json_object_new_string(node_to_str(node)));
	json_object_object_add(obj, "io_nid",
			       json_object_new_string(io_node_to_str(node)));
	json_object_object_add(obj, "zone",
			       json_object_new_uint64(node->zone));
	json_object_object_add(obj, "space",
			       json_object_new_uint64(node->space));
	json_object_object_add(obj, "nr_vnodes",
			       json_object_new_int(node->nr_vnodes));
#ifdef HAVE_DISKVNODES
	disks_obj = json_object_new_array();
	for (i = 0; i < DISK_MAX; i++) {
		struct json_object *disk_obj;
		struct disk_info *d = &node->disks[i];

		if (!d->disk_id)
			continue;
		disk_obj = json_object_new_object();
		json_object_object_add(disk_obj, "num",
				       json_object_new_int(i));
		json_object_object_add(disk_obj, "id",
				       json_object_new_uint64(d->disk_id));
		json_object_object_add(disk_obj, "space",
				       json_object_new_uint64(d->disk_space));
		json_object_array_add(disks_obj, disk_obj);
	}
	json_object_object_add(obj, "disks", disks_obj);
#endif
}

void nodes_to_json(struct sd_node *nodes, int nr_nodes,
		   json_object *obj)
{
	struct json_object *nodes_obj;

	if (!nodes)
		return;

	nodes_obj = json_object_new_array();
	for (int i = 0; i < nr_nodes; i++) {
		struct json_object *node_obj;

		node_obj = json_object_new_object();
		node_to_json(&nodes[i], node_obj);
		json_object_array_add(nodes_obj, node_obj);
	}
	json_object_object_add(obj, "nodes", nodes_obj);
}

void logs_to_json(struct json_object *obj, const struct epoch_log *logs,
		 uint16_t flags)
{
	int i;

	for (i = 0; i < logs->nr_nodes; i++) {
		struct json_object *log_obj =
			json_object_new_object();
		const struct sd_node *entry = logs->nodes + i;
		const char *nid = addr_to_str(entry->nid.addr,
					      entry->nid.port);
		json_object_object_add(log_obj, "nid",
				       json_object_new_string(nid));
		json_object_object_add(log_obj, "nr_vnodes",
				       json_object_new_int(entry->nr_vnodes));
		if (flags & SD_CLUSTER_FLAG_DISKMODE) {
			int nr_disk = 0;

			for (nr_disk = 0; nr_disk < DISK_MAX; nr_disk++) {
				if (entry->disks[nr_disk].disk_id == 0)
					break;
			}
			json_object_object_add(log_obj, "nr_disks",
				json_object_new_int(nr_disk));
		}
		json_object_array_add(obj, log_obj);
	}
}

void logs_to_json_summary(struct json_object *obj, const struct epoch_log *logs,
			  uint16_t flags)
{
	int i;
	int nr_nodes = 0, nr_gateways = 0, nr_disks = 0;

	for (i = 0; i < logs->nr_nodes; i++) {
		const struct sd_node *entry = logs->nodes + i;

		if (entry->nr_vnodes)
			nr_nodes++;
		else
			nr_gateways++;
		if (flags & SD_CLUSTER_FLAG_DISKMODE) {
			int disk = 0;

			for (disk = 0; disk < DISK_MAX; disk++) {
				if (entry->disks[disk].disk_id == 0)
					break;
			}
			nr_disks++;
		}
	}
	json_object_object_add(obj, "nr_nodes",
			       json_object_new_int(nr_nodes));
	json_object_object_add(obj, "nr_gateways",
			       json_object_new_int(nr_gateways));
	if (flags & SD_CLUSTER_FLAG_DISKMODE)
		json_object_object_add(obj, "nr_disks",
				       json_object_new_int(nr_disks));
}

#ifdef HAVE_DISKVNODES
static void json_to_disks(struct json_object *obj, struct sd_node *node)
{
	int j, nr_disks;

	nr_disks = json_object_array_length(obj);
	for (j = 0; j < nr_disks; j++) {
		struct json_object *disk_obj, *num_obj;
		struct json_object *id_obj, *space_obj;
		struct disk_info *disk;
		int disk_num;

		disk_obj = json_object_array_get_idx(obj, j);
		num_obj = json_object_object_get(disk_obj, "num");
		if (!num_obj)
			continue;
		disk_num = json_object_get_int(num_obj);
		if (disk_num >= DISK_MAX) {
			sd_warn("disk number %u too large", disk_num);
			continue;
		}
		disk = &node->disks[disk_num];
		id_obj = json_object_object_get(disk_obj, "id");
		if (id_obj)
			disk->disk_id = json_object_get_uint64(id_obj);
		space_obj = json_object_object_get(disk_obj, "space");
		if (space_obj)
			disk->disk_space = json_object_get_uint64(space_obj);
	}
}
#endif

void json_to_node(struct json_object *obj, struct sd_node *node)
{
	struct json_object_iterator itb, ite;

	itb = json_object_iter_begin(obj);
	ite = json_object_iter_end(obj);

	while (!json_object_iter_equal(&itb, &ite)) {
		const char *key = json_object_iter_peek_name(&itb);
		struct json_object *val_obj = json_object_iter_peek_value(&itb);

		if (!strcmp(key, "nid")) {
			const char *nid_str =
				json_object_get_string(val_obj);
			if (!str_to_node(nid_str, node)) {
				sd_warn("failed to parse '%s'", nid_str);
			}
		} else if (!strcmp(key, "io_nid")) {
			const char *io_nid_str =
				json_object_get_string(val_obj);
			if (!str_to_io_node(io_nid_str, node)) {
				sd_warn("failed to parse '%s'", io_nid_str);
			}
		} else if (!strcmp(key, "nr_vnodes"))
			node->nr_vnodes = json_object_get_int(val_obj);
		else if (!strcmp(key, "zone"))
			node->zone = json_object_get_uint64(val_obj);
		else if (!strcmp(key, "space"))
			node->space = json_object_get_uint64(val_obj);
#ifdef HAVE_DISKVNODES
		else if (!strcmp(key, "disks"))
			json_to_disks(val_obj, node);
#endif
		else
			sd_warn("unhandled node attribute '%s'", key);
		json_object_iter_next(&itb);
	}
}

void json_to_nodes(struct json_object *obj, struct sd_node *nodes,
		   int *nr_nodes)
{
	int i, n = json_object_array_length(obj);

	for (i = 0; i < n; i++) {
		struct json_object *node_obj;
		struct sd_node *node = &nodes[i];

		node_obj = json_object_array_get_idx(obj, i);
		memset(node, 0, sizeof(*node));
		json_to_node(node_obj, node);
	}
	*nr_nodes = n;
}
