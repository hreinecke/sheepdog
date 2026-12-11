/*
 * Copyright (C) 2011 Nippon Telegraph and Telephone Corporation.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#include "dog.h"
#include "json.h"

static struct node_cmd_data {
	bool all_nodes;
	bool recovery_progress;
	bool watch;
	bool local;
	bool force;
} node_cmd_data;

static struct json_object *out_obj;

static void cal_total_vdi_size(uint32_t vid, const char *name, const char *tag,
			       uint32_t snapid, uint32_t flags,
			       const struct sd_inode *i, void *data)
{
	uint64_t *size = data;

	if (!vdi_is_snapshot(&i->header))
		*size += i->header.vdi_size;
}

static int node_list(int argc, char **argv)
{
	struct sd_node *n;
	int i = 0;

	if (json_output)
		out_obj = json_object_new_array();
	else if (!raw_output)
		printf("  Id   Host:Port         V-Nodes       Zone\n");
	rb_for_each_entry(n, &sd_nroot, rb) {
		const char *host = addr_to_str(n->nid.addr, n->nid.port);

		if (json_output) {
			struct json_object *node_obj =
				json_object_new_object();
			node_to_json(n, node_obj);
			json_object_array_add(out_obj, node_obj);
		} else
			printf(raw_output ? "%d %s %d %u\n" :
			       "%4d   %-20s\t%2d%11u\n",
			       i++, host, n->nr_vnodes, n->zone);
	}
	if (json_output) {
		const char *o = json_object_to_json_string(out_obj);

		printf("%s\n", o);
		json_object_put(out_obj);
	}
	return EXIT_SUCCESS;
}

static int node_info(int argc, char **argv)
{
	int ret, success = 0, i = 0;
	uint64_t total_size = 0, total_avail = 0, total_vdi_size = 0;
	struct sd_node *n;
	struct json_object *nodes_obj = NULL;
	int used;
	double ratio;

	if (json_output) {
		out_obj = json_object_new_object();
		nodes_obj = json_object_new_array();
	} else if (!raw_output)
		printf("Id\tSize\tUsed\tAvail\tUse%%\n");

	rb_for_each_entry(n, &sd_nroot, rb) {
		struct sd_req req;
		struct sd_rsp *rsp = (struct sd_rsp *)&req;

		sd_init_req(&req, SD_OP_STAT_SHEEP);

		ret = send_light_req(&n->nid, &req);
		if (ret)
			continue;
		used = rsp->node.store_size - rsp->node.store_free;
		ratio = (double)(used / rsp->node.store_size) * 100;
		if (json_output) {
			struct json_object *node_obj =
				json_object_new_object();

			JSON_ADD_UINT64(node_obj, "size",
					rsp->node.store_size);
			JSON_ADD_UINT64(node_obj, "used", used);
			JSON_ADD_UINT64(node_obj, "free",
					rsp->node.store_free);
			json_object_object_add(node_obj, "ratio",
				json_object_new_double(rsp->node.store_size ?
						       ratio : 0));
			json_object_array_add(nodes_obj, node_obj);
		} else {
			printf(raw_output ? "%d %s %s %s %.0f%%\n" :
			       "%2d\t%s\t%s\t%s\t%3.0f%%\n",
			       i++,
			       strnumber(rsp->node.store_size), strnumber(used),
			       strnumber(rsp->node.store_free),
			       rsp->node.store_size == 0 ? 0 : ratio);
		}
		success++;

		total_size += rsp->node.store_size;
		total_avail += rsp->node.store_free;
	}

	if (success == 0) {
		sd_err("Cannot get information from any nodes");
		return EXIT_SYSFAIL;
	}

	if (parse_vdi(cal_total_vdi_size, SD_INODE_HEADER_SIZE,
		      &total_vdi_size, true, false) < 0)
		return EXIT_SYSFAIL;

	used = total_size - total_avail;
	ratio = (double)(used / total_size) * 100;

	if (json_output) {
		struct json_object *tot_obj =
			json_object_new_object();
		const char *o;

		json_object_object_add(out_obj, "nodes", nodes_obj);
		JSON_ADD_UINT64(tot_obj, "size", total_size);
		JSON_ADD_UINT64(tot_obj, "used", used);
		JSON_ADD_UINT64(tot_obj, "free", total_avail);
		json_object_object_add(tot_obj, "ratio",
				       json_object_new_double(ratio));
		json_object_object_add(out_obj, "total", tot_obj);
		JSON_ADD_UINT64(out_obj, "vdi_size", total_vdi_size);
		o = json_object_to_json_string(out_obj);
		printf("%s\n", o);
		json_object_put(out_obj);
	} else {
		printf(raw_output ? "Total %s %s %s %.0f%% %s\n"
		       : "Total\t%s\t%s\t%s\t%3.0f%%\n\n"
		       "Total virtual image size\t%s\n",
		       strnumber(total_size), strnumber(used),
		       strnumber(total_avail), ratio,
		       strnumber(total_vdi_size));
	}
	return EXIT_SUCCESS;
}

static int get_recovery_state(struct recovery_state *state)
{
	int ret;
	struct sd_req req;
	struct sd_rsp *rsp = (struct sd_rsp *)&req;

	sd_init_req(&req, SD_OP_STAT_RECOVERY);
	req.data_length = sizeof(*state);

	ret = dog_exec_req(&sd_nid, &req, state);
	if (ret < 0) {
		sd_err("Failed to execute request");
		return -1;
	}
	if (rsp->result != SD_RES_SUCCESS) {
		sd_err("%s", sd_strerror(rsp->result));
		return -1;
	}

	return 0;
}

static int node_recovery_progress(void)
{
	int result;
	unsigned int prev_nr_total;
	struct recovery_state rstate;

	/*
	 * ToDos
	 *
	 * 1. Calculate size of actually copied objects.
	 *    For doing this, not so trivial changes for recovery process are
	 *    required.
	 *
	 * 2. Print remaining physical time.
	 *    Even if it is not so accurate, the information is helpful for
	 *    administrators.
	 */

	result = get_recovery_state(&rstate);
	if (result < 0)
		return EXIT_SYSFAIL;

	if (!rstate.in_recovery)
		return EXIT_SUCCESS;

	do {
		prev_nr_total = rstate.nr_total;

		result = get_recovery_state(&rstate);
		if (result < 0)
			break;

		if (!rstate.in_recovery) {
			show_progress(prev_nr_total, prev_nr_total, true);
			break;
		}

		switch (rstate.state) {
		case RW_PREPARE_LIST:
			printf("\rpreparing a checked object list...");
			break;
		case RW_NOTIFY_COMPLETION:
			printf("\rnotifying a completion of recovery...");
			break;
		case RW_RECOVER_OBJ:
			show_progress(rstate.nr_finished, rstate.nr_total,
				      true);
			break;
		default:
			panic("unknown state of recovery: %d", rstate.state);
			break;
		}

		sleep(1);
	} while (true);

	return result < 0 ? EXIT_SYSFAIL : EXIT_SUCCESS;
}

static int node_recovery_info(int argc, char **argv)
{
	struct sd_node *n;
	int ret, i = 0;

	if (node_cmd_data.recovery_progress)
		return node_recovery_progress();

	if (json_output) {
		out_obj = json_object_new_array();
	} else if (!raw_output) {
		printf("Nodes In Recovery:\n");
		printf("  Id   Host:Port         V-Nodes       Zone"
		       "       Progress\n");
	}

	rb_for_each_entry(n, &sd_nroot, rb) {
		struct sd_req req;
		struct sd_rsp *rsp = (struct sd_rsp *)&req;
		struct recovery_state state;

		memset(&state, 0, sizeof(state));

		sd_init_req(&req, SD_OP_STAT_RECOVERY);
		req.data_length = sizeof(state);

		ret = dog_exec_req(&n->nid, &req, &state);
		if (ret < 0)
			return EXIT_SYSFAIL;
		if (rsp->result != SD_RES_SUCCESS) {
			sd_err("%s", sd_strerror(rsp->result));
			return EXIT_FAILURE;
		}

		if (state.in_recovery) {
			const char *host = addr_to_str(n->nid.addr,
						       n->nid.port);
			if (json_output) {
				struct json_object *node_obj =
					json_object_new_object();
				node_to_json(n, node_obj);
				json_object_object_add(node_obj, "nr_finished",
						       json_object_new_int(state.nr_finished));
				json_object_object_add(node_obj, "nr_total",
						       json_object_new_int(state.nr_total));
				json_object_array_add(out_obj, node_obj);
			} else if (raw_output)
				printf("%d %s %d %d %"PRIu64" %"PRIu64"\n", i,
				       host, n->nr_vnodes,
				       n->zone, state.nr_finished,
				       state.nr_total);
			else {
				double pct = 0;

				if (state.nr_total != 0) {
					pct = 100 * (double)state.nr_finished;
					pct = pct / (double)state.nr_total;
				}
				printf("%4d   %-20s%5d%11d%11.1f%%\n", i, host,
				       n->nr_vnodes, n->zone, pct);
			}
		}
		i++;
	}
	if (json_output) {
		const char *o = json_object_to_json_string(out_obj);

		printf("%s\n", o);
		json_object_put(out_obj);
	}
	return EXIT_SUCCESS;
}

static int node_recovery_set(int argc, char **argv)
{
	char *p;
	struct recovery_throttling *rthrottling;

	rthrottling = xmalloc(sizeof(struct recovery_throttling));

	if (!argv[optind] || !argv[optind + 1]) {
		sd_err("Invalid interval max (%s), interval (%s)",
		 argv[optind], argv[optind + 1]);
		exit(EXIT_USAGE);
	}

	/* clear errno before calling strtol */
	errno = 0;

	const long max = strtol(argv[optind], &p, 10);
	if (argv[optind] == p || errno != 0 || *p != '\0' ||
	    max < 0L || (int64_t)UINT32_MAX < (int64_t)max) {
		sd_err("Invalid max (%s)", argv[optind]);
		exit(EXIT_USAGE);
	}
	rthrottling->max_exec_count = (uint32_t)max;

	optind++;

	const long long interval = strtoll(argv[optind], &p, 10);
	if (argv[optind] == p || errno != 0 || *p != '\0' || interval < 0LL) {
		sd_err("Invalid interval (%s)", argv[optind]);
		exit(EXIT_USAGE);
	}
	rthrottling->queue_work_interval = (uint64_t)interval;

	if ((rthrottling->max_exec_count == 0 &&
	 rthrottling->queue_work_interval != 0) ||
	 (rthrottling->max_exec_count != 0 &&
	 rthrottling->queue_work_interval == 0)) {
		sd_err("Invalid interval max (%"PRIu32"), interval (%"PRIu64")",
		rthrottling->max_exec_count, rthrottling->queue_work_interval);
		exit(EXIT_USAGE);
	}

	int ret = 0;
	struct sd_req req;
	struct sd_rsp *rsp = (struct sd_rsp *)&req;

	sd_init_req(&req, SD_OP_SET_RECOVERY);
	req.flags = SD_FLAG_CMD_WRITE;
	req.data_length = sizeof(struct recovery_throttling);
	ret = dog_exec_req(&sd_nid, &req, rthrottling);

	if (ret < 0)
		ret = EXIT_SYSFAIL;

	if (rsp->result == SD_RES_SUCCESS)
		ret = EXIT_SUCCESS;
	else
		ret = EXIT_FAILURE;

	switch (ret) {
	case EXIT_FAILURE:
	case EXIT_SYSFAIL:
		sd_err("Failed to execute request");
		ret = -1;
		break;
	case EXIT_SUCCESS:
		/* do nothing */
		break;
	default:
		sd_err("unknown return code: %d", ret);
		ret = -1;
		break;
	}

	free(rthrottling);
	return ret;
}

static int node_recovery_get(int argc, char **argv)
{
	struct recovery_throttling rthrottling;
	int ret = 0;

	struct sd_req req;
	struct sd_rsp *rsp = (struct sd_rsp *)&req;

	sd_init_req(&req, SD_OP_GET_RECOVERY);
	req.data_length = sizeof(rthrottling);

	ret = dog_exec_req(&sd_nid, &req, &rthrottling);
	if (ret < 0)
		ret = EXIT_SYSFAIL;

	if (rsp->result == SD_RES_SUCCESS)
		ret = EXIT_SUCCESS;
	else
		ret = EXIT_FAILURE;

	switch (ret) {
	case EXIT_FAILURE:
	case EXIT_SYSFAIL:
		sd_err("Failed to execute request");
		ret = -1;
		break;
	case EXIT_SUCCESS:
		sd_info("max (%"PRIu32"), interval (%"PRIu64")",
		 rthrottling.max_exec_count, rthrottling.queue_work_interval);
		break;
	default:
		sd_err("unknown return code: %d", ret);
		ret = -1;
		break;
	}
	return ret;
}

static struct sd_node *idx_to_node(struct rb_root *nroot, int idx)
{
	struct sd_node *n = rb_entry(rb_first(nroot), struct sd_node, rb);

	while (idx--)
		n = rb_entry(rb_next(&n->rb), struct sd_node, rb);

	return n;
}

static int node_kill(int argc, char **argv)
{
	int node_id, ret;
	struct sd_req req;
	const char *p;
	struct node_id *nid = NULL;

	if (node_cmd_data.local)
		nid = &sd_nid;	/* issue kill request to local node */

	if (optind < argc) {
		if (nid) {
			sd_err("don't use -l option and specify node id at the"
			       " same time");
			exit(EXIT_USAGE);
		}

		p = argv[optind++];

		if (!is_numeric(p)) {
			sd_err("Invalid node id '%s', please specify a numeric"
			       " value", p);
			exit(EXIT_USAGE);
		}

		node_id = strtol(p, NULL, 10);
		if (node_id < 0 || node_id >= sd_nodes_nr) {
			sd_err("Invalid node id '%d'", node_id);
			exit(EXIT_USAGE);
		}

		nid = &idx_to_node(&sd_nroot, node_id)->nid;
	}

	if (!nid) {
		sd_err("please specify -l option or node id");
		exit(EXIT_USAGE);
	}

	sd_init_req(&req, SD_OP_KILL_NODE);
	ret = send_light_req(nid, &req);
	if (ret) {
		sd_err("Failed to execute request");
		exit(EXIT_FAILURE);
	}

	return EXIT_SUCCESS;
}

static int do_node_reset(const struct node_id *nid)
{
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	int ret;

	sd_init_req(&hdr, SD_OP_RESET);

	ret = dog_exec_req(nid, &hdr, NULL);
	if (ret < 0)
		return EXIT_SYSFAIL;

	if (rsp->result != SD_RES_SUCCESS) {
		sd_err("failed to reset %s: %s",
		       addr_to_str(nid->addr, nid->port),
		       sd_strerror(rsp->result));
		return EXIT_FAILURE;
	}

	return EXIT_SUCCESS;
}

/*
 * Wait for the requests a node is working on to complete, and have it reset
 * its NVMe controllers.  Without an argument, the node dog is talking to is
 * reset.
 */
static int node_reset(int argc, char **argv)
{
	struct sd_node *n;
	const char *p;
	int node_id, ret;

	if (node_cmd_data.all_nodes) {
		if (optind < argc) {
			sd_err("don't use -A option and specify node id at the"
			       " same time");
			exit(EXIT_USAGE);
		}

		rb_for_each_entry(n, &sd_nroot, rb) {
			ret = do_node_reset(&n->nid);
			if (ret != EXIT_SUCCESS)
				return ret;
		}

		return EXIT_SUCCESS;
	}

	if (optind < argc) {
		p = argv[optind++];

		if (!is_numeric(p)) {
			sd_err("Invalid node id '%s', please specify a numeric"
			       " value", p);
			exit(EXIT_USAGE);
		}

		node_id = strtol(p, NULL, 10);
		if (node_id < 0 || node_id >= sd_nodes_nr) {
			sd_err("Invalid node id '%d'", node_id);
			exit(EXIT_USAGE);
		}

		return do_node_reset(&idx_to_node(&sd_nroot, node_id)->nid);
	}

	return do_node_reset(&sd_nid);
}

static int node_stat(int argc, char **argv)
{
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	struct sd_stat stat, last = { { 0 } };
	int ret;
	bool watch = node_cmd_data.watch ? true : false, first = true;

again:
	sd_init_req(&hdr, SD_OP_STAT);
	hdr.data_length = sizeof(stat);
	ret = dog_exec_req(&sd_nid, &hdr, &stat);
	if (ret < 0)
		return EXIT_SYSFAIL;

	if (rsp->result != SD_RES_SUCCESS) {
		sd_err("failed to get stat information: %s",
		       sd_strerror(rsp->result));
		return EXIT_FAILURE;
	}

	if (watch) {
		if (first) {
			last = stat;
			first = false;
		}
		printf("%s%"PRIu64"\t%"PRIu64"\t%"PRIu64"\t%"PRIu64"\t"
		       "%"PRIu64"\t%"PRIu64"\t%s\t%s\t%s\t%s\t%s\n",
		       raw_output ? "" :
		       "Request\tActive\tTotal\tWrite\tRead\tRemove\tFlush\t"
		       "All WR\tAll RD\tWRBW\tRDBW\tRPS\nClient\t",
		       stat.r.gway_active_nr, stat.r.gway_total_nr,
		       stat.r.gway_total_write_nr, stat.r.gway_total_read_nr,
		       stat.r.gway_total_remove_nr, stat.r.gway_total_flush_nr,
		       strnumber(stat.r.gway_total_rx),
		       strnumber(stat.r.gway_total_tx),
		       strnumber(stat.r.gway_total_rx - last.r.gway_total_rx),
		       strnumber(stat.r.gway_total_tx - last.r.gway_total_tx),
		       strnumber_raw(stat.r.gway_total_nr -
				     last.r.gway_total_nr, true));
		printf("%s%"PRIu64"\t%"PRIu64"\t%"PRIu64"\t%"PRIu64"\t"
		       "%"PRIu64"\t%"PRIu64"\t%s\t%s\t%s\t%s\t%s\n",
		       raw_output ? "" : "Peer\t",
		       stat.r.peer_active_nr, stat.r.peer_total_nr,
		       stat.r.peer_total_write_nr, stat.r.peer_total_read_nr,
		       stat.r.peer_total_remove_nr, 0UL,
		       strnumber(stat.r.peer_total_rx),
		       strnumber(stat.r.peer_total_tx),
		       strnumber(stat.r.peer_total_rx - last.r.peer_total_rx),
		       strnumber(stat.r.peer_total_tx - last.r.peer_total_tx),
		       strnumber_raw(stat.r.peer_total_nr -
				     last.r.peer_total_nr, true));
		last = stat;
		sleep(1);
		goto again;
	} else {
		printf("%s%"PRIu64"\t%"PRIu64"\t%"PRIu64"\t%"PRIu64"\t"
		       "%"PRIu64"\t%"PRIu64"\t%s\t%s\n",
		       raw_output ? "" :
		       "Request\tActive\tTotal\tWrite\tRead\tRemove\tFlush\t"
		       "All WR\tAll RD\nClient\t",
		       stat.r.gway_active_nr, stat.r.gway_total_nr,
		       stat.r.gway_total_read_nr, stat.r.gway_total_write_nr,
		       stat.r.gway_total_remove_nr, stat.r.gway_total_flush_nr,
		       strnumber(stat.r.gway_total_rx),
		       strnumber(stat.r.gway_total_tx));
		printf("%s%"PRIu64"\t%"PRIu64"\t%"PRIu64"\t%"PRIu64"\t"
		       "%"PRIu64"\t%"PRIu64"\t%s\t%s\n",
		       raw_output ? "" : "Peer\t",
		       stat.r.peer_active_nr, stat.r.peer_total_nr,
		       stat.r.peer_total_read_nr, stat.r.peer_total_write_nr,
		       stat.r.peer_total_remove_nr, 0UL,
		       strnumber(stat.r.peer_total_rx),
		       strnumber(stat.r.peer_total_tx));
	}

	return EXIT_SUCCESS;
}

static int node_md_info(struct node_id *nid)
{
	struct sd_md_info info = {};
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	int ret, i;

	sd_init_req(&hdr, SD_OP_MD_INFO);
	hdr.data_length = sizeof(info);

	ret = dog_exec_req(nid, &hdr, &info);
	if (ret < 0)
		return EXIT_SYSFAIL;

	if (rsp->result != SD_RES_SUCCESS) {
		sd_err("failed to get multi-disk information: %s",
		       sd_strerror(rsp->result));
		return EXIT_FAILURE;
	}

	if (json_output)
		out_obj = json_object_new_array();

	for (i = 0; i < info.nr; i++) {
		uint64_t size = info.disk[i].free + info.disk[i].used;
		int ratio = (int)(((double)info.disk[i].used / size) * 100);

		if (json_output) {
			struct json_object *disk_obj =
				json_object_new_object();

			JSON_ADD_STRING(disk_obj, "node",
					addr_to_str(nid->addr, nid->port));
			JSON_ADD_UINT64(disk_obj, "size", size);
			JSON_ADD_UINT64(disk_obj, "used",
					info.disk[i].used);
			JSON_ADD_UINT64(disk_obj, "free",
					info.disk[i].free);
			JSON_ADD_DOUBLE(disk_obj, "ratio", ratio);
			JSON_ADD_STRING(disk_obj, "path",
					info.disk[i].path);
			json_object_array_add(out_obj, disk_obj);
		} else if (raw_output)
			fprintf(stdout, "%s %d %s %s %s %d%% %s\n",
				addr_to_str(nid->addr, nid->port),
				info.disk[i].idx, strnumber(size),
				strnumber(info.disk[i].used),
				strnumber(info.disk[i].free),
				ratio, info.disk[i].path);
		else
			fprintf(stdout, "%2d\t%s\t%s\t%s\t%3d%%\t%s\n",
				info.disk[i].idx, strnumber(size),
				strnumber(info.disk[i].used),
				strnumber(info.disk[i].free),
				ratio, info.disk[i].path);
	}

	if (json_output) {
		const char *o = json_object_to_json_string(out_obj);

		printf("%s\n", o);
		json_object_put(out_obj);
	}
	return EXIT_SUCCESS;
}

static int md_info(int argc, char **argv)
{
	struct sd_node *n;
	int ret, i = 0;

	if (!raw_output && !json_output)
		fprintf(stdout, "Id\tSize\tUsed\tAvail\tUse%%\tPath\n");

	if (!node_cmd_data.all_nodes)
		return node_md_info(&sd_nid);

	rb_for_each_entry(n, &sd_nroot, rb) {
		if (!raw_output && !json_output)
			fprintf(stdout, "Node %d:\n", i++);
		ret = node_md_info(&n->nid);
		if (ret != EXIT_SUCCESS)
			return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static int do_plug_unplug(char *disks, bool plug)
{
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	int ret;

	if (plug)
		sd_init_req(&hdr, SD_OP_MD_PLUG);
	else
		sd_init_req(&hdr, SD_OP_MD_UNPLUG);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = strlen(disks) + 1;

	ret = dog_exec_req(&sd_nid, &hdr, disks);
	if (ret < 0)
		return EXIT_SYSFAIL;

	if (rsp->result != SD_RES_SUCCESS) {
		sd_err("Failed to execute request, look for sheep.log"
		       " for more information");
		return EXIT_FAILURE;
	}

	return EXIT_SUCCESS;
}

#define MD_PLUG_PRINT				\
	"    __\n"				\
	"   ()'`;\n"				\
	"   /\\|`\n"				\
	"  /  |   Caution! The directories to be plugged will be purged.\n" \
	"(/_)_|_  Are you sure you want to continue? [yes/no]: "

static int md_plug(int argc, char **argv)
{
	if (!node_cmd_data.force)
		confirm(MD_PLUG_PRINT);

	return do_plug_unplug(argv[optind], true);
}

#define MD_UNPLUG_PRINT				\
	"    __\n"				\
	"   ()'`;\n"				\
	"   /\\|`\n"				\
	"  /  |   Caution! Recovery will be triggered after unplugging.\n" \
	"(/_)_|_  Are you sure you want to continue? [yes/no]: "

static int md_unplug(int argc, char **argv)
{
	if (!node_cmd_data.force)
		confirm(MD_UNPLUG_PRINT);

	return do_plug_unplug(argv[optind], false);
}

static struct subcommand node_md_cmd[] = {
	{"info", NULL, NULL, "show multi-disk information",
	 NULL, CMD_NEED_NODELIST, md_info},
	{"plug", NULL, NULL, "plug more disk(s) into node",
	 NULL, CMD_NEED_ARG, md_plug},
	{"unplug", NULL, NULL, "unplug disk(s) from node",
	 NULL, CMD_NEED_ARG, md_unplug},
	{NULL},
};

static int node_md(int argc, char **argv)
{
	return do_generic_subcommand(node_md_cmd, argc, argv);
}

static int node_parser(int ch, const char *opt)
{
	switch (ch) {
	case 'A':
		node_cmd_data.all_nodes = true;
		break;
	case 'P':
		node_cmd_data.recovery_progress = true;
		break;
	case 'w':
		node_cmd_data.watch = true;
		break;
	case 'l':
		node_cmd_data.local = true;
		break;
	case 'f':
		node_cmd_data.force = true;
		break;
	}

	return 0;
}

static struct sd_option node_options[] = {
	{'A', "all", false, "operate on all the nodes"},
	{'P', "progress", false, "show progress of recovery in the node"},
	{'w', "watch", false, "watch the stat every second"},
	{'l', "local", false, "issue request to local node"},
	{'f', "force", false, "ignore the confirmation"},
	{'j', "json", false, "generate json output"},
	{ 0, NULL, false, NULL },
};

static struct subcommand node_recovery_cmd[] = {
	{"info", NULL, "aphjPrT", "show recovery information of nodes (default)",
	 NULL, CMD_NEED_NODELIST, node_recovery_info, node_options},
	{"set-throttle", "<max> <interval>", NULL, "set new throttling", NULL,
	 CMD_NEED_ARG|CMD_NEED_NODELIST, node_recovery_set, node_options},
	{"get-throttle", NULL, NULL, "get current throttling", NULL,
	 CMD_NEED_NODELIST, node_recovery_get, node_options},
	{NULL},
};

static int node_recovery(int argc, char **argv)
{
	int ret;
	if (argc == optind) {
		ret = update_node_list(SD_MAX_NODES);
		if (ret < 0) {
			sd_err("Failed to get node list");
			exit(EXIT_SYSFAIL);
		}
		return node_recovery_info(argc, argv);
	}

	return do_generic_subcommand(node_recovery_cmd, argc, argv);
}

static int node_log_level_set(int argc, char **argv)
{
	int ret = 0;
	char *loglevel_str = argv[optind];

	ret = do_loglevel_set(&sd_nid, loglevel_str);
	switch (ret) {
	case EXIT_USAGE:
		sd_err("invalid loglevel: %s", loglevel_str);
		sd_err("available loglevels:");
		dump_loglevels(true);

		ret = -1;
		break;
	case EXIT_FAILURE:
	case EXIT_SYSFAIL:
		sd_err("Failed to execute request");
		ret = -1;
		break;
	case EXIT_SUCCESS:
		/* do nothing */
		break;
	default:
		sd_err("unknown return code of do_loglevel_set(): %d", ret);
		ret = -1;
		break;
	}

	return ret;
}

static int node_log_level_get(int argc, char **argv)
{
	int ret = 0, loglevel = -1;

	ret = do_loglevel_get(&sd_nid, &loglevel);
	switch (ret) {
	case EXIT_FAILURE:
	case EXIT_SYSFAIL:
		sd_err("Failed to execute request");
		ret = -1;
		break;
	case EXIT_SUCCESS:
		sd_info("%s (%d)", loglevel_to_str(loglevel), loglevel);
		break;
	default:
		sd_err("unknown return code of do_loglevel_get(): %d", ret);
		ret = -1;
		break;
	}

	return ret;
}

static int node_log_level_list(int argc, char **argv)
{
	dump_loglevels(false);

	return EXIT_SUCCESS;
}

static struct subcommand node_log_level_cmd[] = {
	{"set", "<log level>", NULL, "set new loglevel",
	 NULL, CMD_NEED_ARG, node_log_level_set},
	{"get", NULL, NULL, "get current loglevel",
	 NULL, 0, node_log_level_get},
	{"list", NULL, NULL, "list available loglevels",
	 NULL, 0, node_log_level_list},
	{NULL},
};

static int node_log_level(int argc, char **argv)
{
	return do_generic_subcommand(node_log_level_cmd, argc, argv);
}

static struct subcommand node_log_cmd[] = {
	{"level", "<subcommand>", NULL, "manipulate loglevel",
	 node_log_level_cmd, CMD_NEED_ARG, node_log_level},
	{NULL},
};

static int node_log(int argc, char **argv)
{
	return do_generic_subcommand(node_log_cmd, argc, argv);
}

static int do_vnodes_set(const struct node_id *nid, int *nr_vnodes)
{
	int ret = 0;
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;

	sd_init_req(&hdr, SD_OP_SET_VNODES);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(nr_vnodes);

	ret = dog_exec_req(nid, &hdr, nr_vnodes);
	if (ret < 0)
		return EXIT_SYSFAIL;

	if (rsp->result != SD_RES_SUCCESS)
		return EXIT_FAILURE;

	return ret;
}

static int node_vnodes_set(int argc, char **argv)
{
	int ret = 0;
	int32_t nr_vnodes = str_to_u16(argv[optind]);

	if (errno != 0 || nr_vnodes < 1) {
		sd_err("Invalid number of vnodes '%s': must be an integer "
			"between 1 and %u",
			argv[optind], UINT16_MAX);
		exit(EXIT_USAGE);
	}

	ret = do_vnodes_set(&sd_nid, &nr_vnodes);

	switch (ret) {
	case EXIT_FAILURE:
	case EXIT_SYSFAIL:
		sd_err("Failed to execute request");
		ret = -1;
		break;
	case EXIT_SUCCESS:
		/* do nothing */
		break;
	default:
		sd_err("unknown return code of do_vnodes_set(): %d", ret);
		ret = -1;
		break;
	}

	return ret;
}

static struct subcommand node_vnodes_cmd[] = {
	{"set", "<num of vnodes>", NULL, "set new vnodes",
	 NULL, CMD_NEED_ARG, node_vnodes_set},
	{NULL},
};

static int node_vnodes(int argc, char **argv)
{
	return do_generic_subcommand(node_vnodes_cmd, argc, argv);
}

static int node_format(int argc, char **argv)
{
	char *dir = argv[optind++], *store_name;
	char config_path[PATH_MAX];
	struct stat st;
	int ret, fd;
	struct node_info info;

	/*
	 * TODO: for more safe operation, this command should acquire lock which
	 * is shared with sheep process
	 */

	if (optind == argc) {
		sd_err("specify store format");
		return EXIT_USAGE;
	}
	store_name = argv[optind];

	if (strcmp(store_name, "plain") && strcmp(store_name, "tree")) {
		/*
		 * FIXME: store names should be macro defined in somewhere
		 * suitable
		 */
		sd_err("expected store format: plain, tree");
		return EXIT_SYSFAIL;
	}

	memset(config_path, 0, sizeof(config_path));
	snprintf(config_path, PATH_MAX, "%s/" NODE_CONFIG_PATH, dir);

	ret = stat(config_path, &st);
	if (ret < 0) {
		if (errno != ENOENT) {
			sd_err("failed to check existence of config (%s): %m",
			       config_path);
			return EXIT_SYSFAIL;
		}
	} else {
		/* TODO: dialogue and force option? */
		sd_err("config file already exists: %s", config_path);
		return EXIT_SYSFAIL;
	}

	fd = open(config_path, O_CREAT | O_WRONLY, S_IRUSR | S_IWUSR);
	if (fd < 0) {
		sd_err("failed to create a config file (%s): %m", config_path);
		return EXIT_SYSFAIL;
	}

	memset(&info, 0, sizeof(info));
	memcpy(info.store, store_name, STORE_LEN);
	ret = xwrite(fd, &info, sizeof(info));
	if (ret != sizeof(info)) {
		sd_err("failed to write a config file (%s): %m", config_path);
		return EXIT_SYSFAIL;
	}

	return 0;
}

static struct subcommand node_cmd[] = {
	{"kill", "<node id>", "ajprhlT", "kill node", NULL,
	 CMD_NEED_ROOT|CMD_NEED_NODELIST, node_kill, node_options},
	{"list", NULL, "ajprhT", "list nodes", NULL,
	 CMD_NEED_NODELIST, node_list},
	{"info", NULL, "ajprhT", "show information about each node", NULL,
	 CMD_NEED_NODELIST, node_info},
	{"recovery", "<max> <interval>", "ajphPrT",
	 "show recovery information or set/get recovery speed throttling of nodes",
	 node_recovery_cmd, 0, node_recovery, node_options},
	{"md", "[disks]", "ajprAfhT", "See 'dog node md' for more information",
	 node_md_cmd, CMD_NEED_ROOT|CMD_NEED_ARG, node_md, node_options},
	{"stat", NULL, "aprwhT", "show stat information about the node", NULL,
	 0, node_stat, node_options},
	{"reset", "[node id]", "aprAhT",
	 "wait for the outstanding requests of the node to complete, "
	 "then reset its NVMe controllers", NULL,
	 CMD_NEED_NODELIST, node_reset, node_options},
	{"log", NULL, "aphT", "show or set log level of the node", node_log_cmd,
	 CMD_NEED_ROOT|CMD_NEED_ARG, node_log},
	{"vnodes", "<num of vnodes>", "aph", "set new vnodes", node_vnodes_cmd,
	 CMD_NEED_ROOT|CMD_NEED_ARG, node_vnodes},
	{"format", "<directory of sheep> <a name of store format>",
	 "aphT", "initialize store format of the node", NULL, CMD_NEED_ARG,
	 node_format},
	{NULL,},
};

struct command node_command = {
	"node",
	node_cmd,
	node_parser
};
