/*
 * Copyright (C) 2025 Hannes Reinecke, SUSE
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
#include <sys/time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdlib.h>
#include <search.h>
#include <uuid/uuid.h>

#include "dog.h"
#include "sha1.h"
#include "fec.h"
#include "json.h"

static struct json_object *out_obj;

static struct sd_option acl_options[] = {
	{'f', "force", false, "do operation forcibly"},
	{'n', "nsid", true, "NVMe namespace id of the VDI, default the\n"
	 "                          lowest free one"},
	{ 0, NULL, false, NULL },
};

static struct acl_cmd_data {
	bool force;
	uint32_t nsid;
} acl_cmd_data = { false, 0 };

/*
 * An ACL is an ordinary VDI carrying the SD_VDI_FLAG_ACL marker; the VDIs it
 * grants access to are listed in its data_vdi_id[] array.  Look one up by name
 * and read the first 'size' bytes of its inode, which must cover at least the
 * header.
 */
static int read_acl_inode(const char *aclname, uint32_t *acl_vid,
			  struct sd_inode *inode, size_t size)
{
	uint32_t vid;
	int ret;

	ret = find_vdi_name(aclname, 0, "", 0, &vid);
	if (ret != SD_RES_SUCCESS) {
		sd_err("Failed to open ACL %s: %s", aclname, sd_strerror(ret));
		return ret;
	}

	ret = dog_read_object(vid_to_vdi_oid(vid), inode, size, 0, true);
	if (ret != SD_RES_SUCCESS)
		return ret;

	if (!vdi_is_acl(&inode->header)) {
		sd_err("%s is not an ACL", aclname);
		return SD_RES_INVALID_PARMS;
	}

	*acl_vid = vid;
	return SD_RES_SUCCESS;
}

static int acl_create_vdi(const char *vdiname, unsigned int flags,
			  uint32_t *vid)
{
	char buf[SD_MAX_VDI_LEN];
	int ret;
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;

	memset(buf, 0, sizeof(buf));
	pstrcpy(buf, SD_MAX_VDI_LEN, vdiname);

	sd_init_req(&hdr, SD_OP_NEW_VDI);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = SD_MAX_VDI_LEN;
	hdr.vdi.vdi_size = SD_INODE_SIZE;
	hdr.vdi.vdi_flags = flags;

	ret = dog_exec_req(&sd_nid, &hdr, buf);
	if (ret < 0) {
		sd_err("Failed to create VDI %s: error %d",
		       vdiname, ret);
		return SD_RES_EIO;
	}
	if (rsp->result != SD_RES_SUCCESS) {
		sd_err("Failed to create VDI %s: %s",
		       vdiname, sd_strerror(rsp->result));
		ret = rsp->result;;
	} else
		*vid = rsp->vdi.vdi_id;

	return ret;
}

static int acl_delete_vdi(const char *vdiname)
{
	char buf[SD_MAX_VDI_LEN];
	int ret;
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;

	sd_init_req(&hdr, SD_OP_DEL_VDI);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(buf);
	memset(buf, 0, sizeof(buf));
	pstrcpy(buf, SD_MAX_VDI_LEN, vdiname);

	ret = dog_exec_req(&sd_nid, &hdr, buf);
	if (ret < 0) {
		sd_err("Failed to execute SD_OP_DEL_VDI");
		return SD_RES_EIO;
	}

	if (rsp->result != SD_RES_SUCCESS) {
		sd_err("Failed to delete %s: %s", vdiname,
		       sd_strerror(rsp->result));
		ret = rsp->result;
	}
	return ret;
}

struct acl_vdi_info {
	uint32_t acl;
	unsigned int count;
};

static void count_acl_objs(uint32_t vid, const char *name, const char *tag,
			   uint32_t snapid, uint32_t flags,
			   const struct sd_inode *i, void *data)
{
	struct acl_vdi_info *info = data;

	if (i->header.acl_id == info->acl)
		info->count++;
}

static int acl_create(int argc, char **argv)
{
	const char *aclname = argv[optind++];
	struct acl_vdi_info info;
	uint32_t acl_vid = 0;
	int ret;
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;

	/*
	 * 'dog vdi -A any' means every ACL and 'dog vdi alter-acl <vdi> none'
	 * means no ACL at all, so neither word may name one.
	 */
	if (!strcmp(aclname, "any") || !strcmp(aclname, "none")) {
		sd_err("'%s' is reserved and cannot name an ACL", aclname);
		return EXIT_FAILURE;
	}

	sd_init_req(&hdr, SD_OP_CLUSTER_STATUS);
	ret = dog_exec_req(&sd_nid, &hdr, NULL);
	if (ret < 0) {
		sd_err("Fail to execute request: SD_OP_CLUSTER_STATUS");
		return EXIT_FAILURE;
	}

	if (rsp->result == SD_RES_SUCCESS &&
	    !rsp->cluster.ctime)
		rsp->result = SD_RES_WAIT_FOR_FORMAT;

	if (rsp->result != SD_RES_SUCCESS) {
		sd_err("Failed to get cluster status: %s",
		       sd_strerror(rsp->result));
		return EXIT_FAILURE;
	}

	ret = acl_create_vdi(aclname, SD_VDI_FLAG_ACL, &acl_vid);
	if (ret != SD_RES_SUCCESS || acl_vid == 0) {
		sd_err("Failed to create ACL %s: %s",
		       aclname, sd_strerror(ret));
		return EXIT_FAILURE;
	}

	/* Sanity check: the ACL should not be referenced by any VDI objects */
	memset(&info, 0, sizeof(info));
	info.acl = acl_vid;
	if (parse_vdi(count_acl_objs, SD_INODE_HEADER_SIZE,
		      &info, true, false) < 0)
		return EXIT_SYSFAIL;
	if (info.count) {
		sd_err("ACL %"PRIx32" referenced by %u VDI ACLs",
		       acl_vid, info.count);
		if (!acl_cmd_data.force) {
			ret = acl_delete_vdi(aclname);
			if (ret != SD_RES_SUCCESS)
				return EXIT_SYSFAIL;
			return EXIT_FAILURE;
		}
	}
	if (verbose) {
		if (json_output) {
			const char *o;

			out_obj = json_object_new_object();
			JSON_ADD_INT(out_obj, "vdi_id", acl_vid);
			o = json_object_to_json_string(out_obj);
			printf("%s\n", o);
			json_object_put(out_obj);
		} else if (raw_output)
			printf("%x\n", acl_vid);
		else
			printf("VDI ID of newly created ACL: %x\n", acl_vid);
	}
	return EXIT_SUCCESS;
}

static int acl_delete(int args, char **argv)
{
	const char *aclname = argv[optind++];
	struct sd_inode *inode;
	struct acl_vdi_info info;
	uint32_t acl_vid;
	int ret = EXIT_SUCCESS;

	/* refuse to delete an ordinary VDI which happens to share the name */
	inode = xzalloc(SD_INODE_HEADER_SIZE);
	ret = read_acl_inode(aclname, &acl_vid, inode, SD_INODE_HEADER_SIZE);
	free(inode);
	if (ret != SD_RES_SUCCESS)
		return ret == SD_RES_NO_VDI ? EXIT_MISSING : EXIT_FAILURE;

	/* refuse to delete an ACL which is still referenced by VDI objects */
	memset(&info, 0, sizeof(info));
	info.acl = acl_vid;
	if (parse_vdi(count_acl_objs, SD_INODE_HEADER_SIZE,
		      &info, true, false) < 0)
		return EXIT_SYSFAIL;
	if (info.count) {
		sd_err("ACL %"PRIx32" is not empty, %u VDI ACLs still in use",
		       acl_vid, info.count);
		if (!acl_cmd_data.force)
			return EXIT_FAILURE;
	}
	ret = acl_delete_vdi(aclname);
	if (ret != SD_RES_SUCCESS) {
		sd_err("Failed to delete %s: %s", aclname,
		       sd_strerror(ret));
		if (ret == SD_RES_NO_VDI)
			ret = EXIT_MISSING;
		else
			ret = EXIT_FAILURE;
	}
	return ret;
}

static int acl_register(int argc, char **argv)
{
	int ret = 0;
	const char *aclname = argv[optind++];
	uint32_t acl_vid;
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	char buf[SD_MAX_VDI_LEN];
	const char *owner = NULL;

	if (!argv[optind]) {
		sd_err("Owner must be specified");
		return EXIT_USAGE;
	}
	owner = argv[optind];

	ret = find_acl_name(aclname, &acl_vid);
	if (ret != SD_RES_SUCCESS) {
		sd_err("Failed to find ACL %s: %s",
		       aclname, sd_strerror(ret));
		return EXIT_FAILURE;
	}

	memset(buf, 0, sizeof(buf));

	sd_init_req(&hdr, SD_OP_REGISTER_VDI);
	hdr.vdi_lock.vid = acl_vid;
	hdr.vdi_lock.acl = LOCK_TYPE_SHARED;
	pstrcpy(buf, SD_MAX_VDI_LEN, owner);
	hdr.data_length = SD_MAX_VDI_LEN;
	hdr.flags = SD_FLAG_CMD_WRITE;

	ret = dog_exec_req(&sd_nid, &hdr, buf);
	if (ret < 0) {
		sd_err("Failed to register ACL %s owner", aclname);
		return EXIT_SYSFAIL;
	}
	if (rsp->result != SD_RES_SUCCESS) {
		sd_err("Failed to register ACL %s owner: %s",
		       aclname, sd_strerror(rsp->result));
		return EXIT_FAILURE;
	}

	return EXIT_SUCCESS;
}

static int acl_unregister(int argc, char **argv)
{
	const char *aclname = argv[optind++];
	int ret = EXIT_SUCCESS;
	uint32_t acl_vid;
	char buf[SD_MAX_VDI_LEN];
	const char *owner;

	if (!argv[optind]) {
		sd_err("Owner must be specified");
		return EXIT_USAGE;
	}
	owner = argv[optind];

	ret = find_acl_name(aclname, &acl_vid);
	if (ret != SD_RES_SUCCESS) {
		sd_err("Failed to find ACL %s: %s",
		       aclname, sd_strerror(ret));
		return EXIT_FAILURE;
	}

	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;

	sd_init_req(&hdr, SD_OP_UNREGISTER_VDI);
	hdr.vdi_lock.vid = acl_vid;
	hdr.vdi_lock.acl = LOCK_TYPE_SHARED;
	pstrcpy(buf, sizeof(buf), owner);
	hdr.data_length = sizeof(buf);
	hdr.flags = SD_FLAG_CMD_WRITE;
	ret = dog_exec_req(&sd_nid, &hdr, buf);
	if (ret < 0) {
		sd_err("Failed to unregister ACL %s: %m", aclname);
		ret = EXIT_FAILURE;
	} else if (rsp->result != SD_RES_SUCCESS) {
		sd_err("Failed to unregister ACL %s: %s", aclname,
		       sd_strerror(rsp->result));
		ret = EXIT_FAILURE;
	} else
		ret = EXIT_SUCCESS;

	return ret;
}

static int acl_detail(int argc, char **argv)
{
	uint32_t acl_vid;
	const char *aclname = argv[optind];
	int ret = 0;
	struct vdi_lock_state *vls_data;
	uint32_t lock_state;

	if (json_output)
		out_obj = json_object_new_array();

	if (!aclname)
		return EXIT_USAGE;

	ret = find_acl_name(aclname, &acl_vid);
	if (ret != SD_RES_SUCCESS) {
		sd_err("Failed to find ACL %s: %s",
		       aclname, sd_strerror(ret));
		return EXIT_FAILURE;
	}
	ret = find_vdi_lock_state(acl_vid, LOCK_TYPE_ANY, UINT32_MAX,
				  &vls_data, &lock_state);
	if (ret < 0)
		return EXIT_FAILURE;
	if (json_output) {
		struct vdi_lock_state *vls = vls_data;
		const char *state_str;

		for (int i = 0; i < ret; i += sizeof(*vls)) {
			struct json_object *st_obj =
				json_object_new_object();
			const char *lock_str = "acl";

			if (ret - i < sizeof(*vls))
				break;
			JSON_ADD_INT(st_obj, "vid", vls->vid);
			switch (vls->acl) {
			case LOCK_TYPE_NORMAL:
				lock_str = "normal";
				vls->acl = 0;
				break;
			case LOCK_TYPE_SHARED:
				lock_str = "shared";
				vls->acl = 0;
				break;
			default:
				break;
			}
			JSON_ADD_STRING(st_obj, "type", lock_str);
			if (vls->acl)
				JSON_ADD_INT(st_obj, "acl", vls->acl);
			JSON_ADD_INT(st_obj, "count", vls->count);
			JSON_ADD_INT(st_obj, "index", vls->index);
			if (strlen(vls->owner))
				JSON_ADD_STRING(st_obj, "owner", vls->owner);
			JSON_ADD_STRING(st_obj, "sender",
					node_id_to_str(&vls->sender, false));
			switch(vls->state) {
			case SHARED_LOCK_STATE_MODIFIED:
				state_str = "modified";
				break;
			case SHARED_LOCK_STATE_SHARED:
				state_str = "shared";
				break;
			case SHARED_LOCK_STATE_INVALIDATED:
				state_str = "invalidated";
				break;
			default:
				state_str = NULL;
				break;
			}
			if (state_str)
				JSON_ADD_STRING(st_obj, "state", state_str);
			json_object_array_add(out_obj, st_obj);
			vls++;
		}
	}
	free(vls_data);
	if (json_output) {
		const char *o;

		o = json_object_to_json_string(out_obj);
		printf("%s\n", o);
		json_object_put(out_obj);
	}

	return EXIT_SUCCESS;
}

struct get_acl_info {
	struct json_object *obj;
	const char *name;
	const char *tag;
	uint32_t snapid;
	uint32_t acl;
	uint32_t nsid;
};

static void print_acl_list(uint32_t vid, const char *name, const char *tag,
			   uint32_t snapid, uint32_t flags,
			   const struct sd_inode *i, void *data)
{
	bool is_clone = false;
	time_t ti;
	struct tm tm;
	char dbuf[128];
	struct get_acl_info *info = data;
	struct json_object *acl_vdi_obj = NULL;
	struct json_object *acl_member_obj = NULL;
	bool is_acl = i->header.vdi_flags & SD_VDI_FLAG_ACL;
	uint32_t j;

	if (info) {
		if (info->name && strcmp(name, info->name) != 0)
			return;
	}

	/*
	 * The VDIs an ACL guards are ordinary VDIs printed as records of their
	 * own, so only JSON output has a place to put them; in text mode they
	 * would show up as bogus rows of the ACL table.
	 */
	if (is_acl && json_output) {
		acl_vdi_obj = json_object_new_array();
		acl_member_obj = json_object_new_array();

		for (j = 0; j < i->header.max_data_id_nr; j++) {
			struct get_acl_info vdi_info = {
				.obj = acl_vdi_obj,
				.nsid = j + 1,
			};
			struct sd_inode *vdi_inode;
			uint32_t vdi_vid = i->data_vdi_id[j];

			vdi_inode = xzalloc(SD_INODE_HEADER_SIZE);
			/*
			 * Like acl_slot_in_use(), a slot whose VDI is gone or
			 * isn't in this ACL is empty: 'acl add vdi' fills the
			 * slot before it sets the ACL of the VDI, and dying
			 * in between leaves the slot behind.
			 */
			if (vdi_vid &&
			    dog_read_object(vid_to_vdi_oid(vdi_vid),
					    vdi_inode, SD_INODE_HEADER_SIZE,
					    0, true) != SD_RES_SUCCESS)
				sd_err("Failed to read inode of VDI %"PRIx32,
				       vdi_vid);
			if (strlen(vdi_inode->header.name) &&
			    vdi_inode->header.acl_id == vid)
				print_acl_list(vdi_vid,
					       vdi_inode->header.name,
					       vdi_inode->header.tag,
					       0, 0, vdi_inode,
					       &vdi_info);
			else
				/* An empty entry keeps the NSIDs in place */
				json_object_array_add(vdi_info.obj,
					json_object_new_object());
			free(vdi_inode);
		}
		for (j = 0; j < sizeof(i->header.metadata);
		     j += SD_MAX_VDI_LEN) {
			char *member = (char *)&i->header.metadata[j];

			if (strlen(member))
				json_object_array_add(acl_member_obj,
					json_object_new_string(member));
		}
	}
	ti = i->header.create_time >> 32;
	if (raw_output) {
		snprintf(dbuf, sizeof(dbuf), "%" PRIu64, (uint64_t) ti);
	} else {
		localtime_r(&ti, &tm);
		strftime(dbuf, sizeof(dbuf), TIME_FORMAT, &tm);
	}

	if (i->header.snap_id == 1 && i->header.parent_vdi_id != 0)
		is_clone = true;

	if (json_output) {
		struct json_object *vdi_obj =
			json_object_new_object();
		uuid_t uuid;
		char uuid_str[UUID_STR_LEN];

		JSON_ADD_STRING(vdi_obj, "name", name);
		JSON_ADD_INT(vdi_obj, "vdi_id", vid);
		if (info->nsid)
			JSON_ADD_INT(vdi_obj, "nsid", info->nsid);
		if (i->header.acl_id > 0)
			JSON_ADD_INT(vdi_obj, "acl_id", i->header.acl_id);
		memcpy((char *)uuid, &i->header.uuid, 16);
		if (!uuid_is_null(uuid)) {
			uuid_unparse(uuid, uuid_str);
			JSON_ADD_STRING(vdi_obj, "uuid", uuid_str);
		}
		JSON_ADD_UINT64(vdi_obj, "vdi_size",
				i->header.vdi_size);
		if (vdi_is_snapshot(&i->header))
			JSON_ADD_INT(vdi_obj, "snapid", snapid);
		JSON_ADD_STRING(vdi_obj, "create_time", dbuf);
		JSON_ADD_UINT64(vdi_obj, "vdi_epoch",
				i->header.vdi_epoch);
		JSON_ADD_BOOL(vdi_obj, "is_snapshot",
				 vdi_is_snapshot(&i->header));
		JSON_ADD_BOOL(vdi_obj, "is_clone", is_clone);
		if (strlen(i->header.tag))
			JSON_ADD_STRING(vdi_obj, "tag",
					i->header.tag);
		if (is_acl) {
			JSON_ADD_BOOL(vdi_obj, "deny",
				      acl_denies_all(&i->header));
			json_object_object_add(vdi_obj, "vdi", acl_vdi_obj);
			json_object_object_add(vdi_obj, "member",
					       acl_member_obj);
		}
		json_object_array_add(info->obj, vdi_obj);
	} else if (raw_output) {
		printf("%c ", vdi_is_snapshot(&i->header) ?
		       's' : (is_clone ? 'c' : '='));
		while (*name) {
			if (isspace(*name) || *name == '\\')
				putchar('\\');
			putchar(*name++);
		}
		printf(" %d %s %s %" PRIx32 " %s %" PRIu8 "\n",
		       snapid, strnumber(i->header.vdi_size),
		       dbuf, vid,
		       i->header.tag, i->header.block_size_shift);
	} else {
		printf("%c %-8s %5d %7s %s  %7" PRIx32
		       " %13s %3" PRIu8 "\n",
		       vdi_is_snapshot(&i->header) ?
		       's' : (is_clone ? 'c' : ' '),
		       name, snapid,
		       strnumber(i->header.vdi_size),
		       dbuf, vid,
		       i->header.tag, i->header.block_size_shift);
	}
}

static int acl_list(int argc, char **argv)
{
	const char *aclname = argv[optind];
	struct get_acl_info info;

	memset(&info, 0, sizeof(info));

	if (json_output) {
		out_obj = json_object_new_array();
		info.obj = out_obj;
	}
	else if (!raw_output)
		printf("  Name        Id    Size    Used  Shared"
		       "    Creation time   ACL id  Copies  Tag"
		       "   Block Size Shift\n");

	if (aclname) {
		info.name = aclname;
		if (parse_vdi(print_acl_list, SD_INODE_SIZE, &info,
			      true, true) < 0)
			return EXIT_SYSFAIL;
		if (json_output) {
			const char *o = json_object_to_json_string(out_obj);
			printf("%s\n", o);
			json_object_put(out_obj);
		}
		return EXIT_SUCCESS;
	}

	if (parse_vdi(print_acl_list, SD_INODE_SIZE, &info, true, true) < 0)
		return EXIT_SYSFAIL;

	if (json_output) {
		const char *o;

		o = json_object_to_json_string(out_obj);
		printf("%s\n", o);
		json_object_put(out_obj);
	}
	return EXIT_SUCCESS;
}

/*
 * Whether slot 'idx' of the ACL holds a VDI.  'dog vdi delete' leaves
 * the slot of a deleted VDI in place, so a slot naming a VDI which is
 * gone or no longer in this ACL is free.
 */
static bool acl_slot_in_use(const struct sd_inode *inode, uint32_t acl_vid,
			    uint32_t idx)
{
	struct sd_inode_header *hdr;
	uint32_t vid = inode->data_vdi_id[idx];
	bool in_use = false;

	if (idx >= inode->header.max_data_id_nr || !vid)
		return false;

	hdr = xzalloc(SD_INODE_HEADER_SIZE);
	if (dog_read_object(vid_to_vdi_oid(vid), hdr, SD_INODE_HEADER_SIZE,
			    0, true) == SD_RES_SUCCESS)
		in_use = strlen(hdr->name) &&
			hdr->acl_id == acl_vid;
	free(hdr);
	return in_use;
}

/*
 * Print the VDIs guarded by an ACL, straight out of its own mapping table.
 * 'acl remove vdi' leaves holes behind, so walk the table up to max_data_id_nr
 * rather than stopping at the first empty slot.  Requires a full inode.
 */
static void print_acl_vdi_list(const struct sd_inode *inode, uint32_t acl_vid)
{
	if (json_output)
		out_obj = json_object_new_array();
	else if (!raw_output)
		printf("ACL %"PRIx32" contains:\n", acl_vid);

	for (uint32_t i = 0; i < inode->header.max_data_id_nr; i++) {
		uint32_t vid = inode->data_vdi_id[i];

		if (!acl_slot_in_use(inode, acl_vid, i))
			continue;

		if (json_output) {
			struct json_object *vdi_obj = json_object_new_object();

			JSON_ADD_INT(vdi_obj, "vdi_id", vid);
			json_object_array_add(out_obj, vdi_obj);
		} else if (raw_output)
			printf("%08"PRIx32" ", vid);
		else
			printf("VDI %"PRIx32"\n", vid);
	}

	if (json_output) {
		const char *o = json_object_to_json_string(out_obj);

		printf("%s\n", o);
		json_object_put(out_obj);
	} else if (raw_output)
		printf("\n");
}

/* Print the members of an ACL; the header alone is enough for these. */
static void print_acl_member_list(const struct sd_inode *inode,
				  uint32_t acl_vid)
{
	if (json_output)
		out_obj = json_object_new_array();
	else if (!raw_output)
		printf("ACL %"PRIx32" contains:\n", acl_vid);

	for (uint32_t i = 0; i < sizeof(inode->header.metadata);
	     i += SD_MAX_VDI_LEN) {
		const char *member = (const char *)&inode->header.metadata[i];

		if (!strlen(member))
			continue;

		if (json_output)
			json_object_array_add(out_obj,
					      json_object_new_string(member));
		else if (raw_output)
			printf("%s ", member);
		else
			printf("member %s\n", member);
	}

	if (json_output) {
		const char *o = json_object_to_json_string(out_obj);

		printf("%s\n", o);
		json_object_put(out_obj);
	} else if (raw_output)
		printf("\n");
}

/* Write max_data_id_nr and vdi_epoch of the ACL */
static int acl_write_nr(struct sd_inode *inode, uint32_t acl_vid)
{
	size_t start = offsetof(struct sd_inode_header, max_data_id_nr);
	size_t end = offsetof(struct sd_inode_header, vdi_epoch) +
		sizeof(inode->header.vdi_epoch);

	return dog_write_object(vid_to_vdi_oid(acl_vid), 0,
				(char *)&inode->header + start,
				end - start, start,
				SD_FLAG_CMD_DIRECT | SD_FLAG_CMD_TGT,
				SD_MAX_COPIES, 0, false);
}

static int acl_write_slot(uint32_t acl_vid, uint32_t idx, uint32_t vid)
{
	return dog_write_object(vid_to_vdi_oid(acl_vid), 0,
				&vid, sizeof(uint32_t),
				offsetof(struct sd_inode, data_vdi_id[idx]),
				SD_FLAG_CMD_DIRECT | SD_FLAG_CMD_TGT,
				SD_MAX_COPIES, 0, false);
}

/*
 * The slot of a VDI in data_vdi_id[] of the ACL is the NSID of its
 * namespace minus one, so '-n nsid' picks the slot; without it the VDI
 * gets the lowest free NSID.  The NVMe targets of the sheep register the
 * namespace once the ACL of the VDI is set, and look up its NSID then, so
 * the slot and max_data_id_nr must be written before.
 */
static int acl_add_vdi(int argc, char **argv)
{
	const char *aclname = argv[optind++];
	const char *vdiname = NULL;
	uint32_t acl_vid, vid, old_nr, idx;
	struct sd_inode *inode = NULL;
	int ret;

	if (!argv[optind]) {
		sd_err("Please specify the VDI to add");
		return EXIT_USAGE;
	}
	vdiname = argv[optind];

	inode = xmalloc(sizeof(*inode));
	ret = read_acl_inode(aclname, &acl_vid, inode, sizeof(*inode));
	if (ret != SD_RES_SUCCESS) {
		ret = EXIT_FAILURE;
		goto out;
	}

	/* only a VDI which is not part of an ACL can be added */
	ret = find_vdi_name(vdiname, 0, "", 0, &vid);
	if (ret != SD_RES_SUCCESS) {
		/*
		 * A VDI already guarded by an ACL is invisible without it, so
		 * the lookup above cannot tell 'no such VDI' from 'already in
		 * this ACL'.  Retry through the ACL to pick the right message.
		 */
		if (find_vdi_name(vdiname, 0, "", acl_vid, &vid) ==
		    SD_RES_SUCCESS)
			sd_err("ACL %"PRIx32" already contains VDI %"PRIx32,
			       acl_vid, vid);
		else
			sd_err("Failed to open VDI %s: %s",
			       vdiname, sd_strerror(ret));
		ret = EXIT_FAILURE;
		goto out;
	}

	for (idx = 0; idx < inode->header.max_data_id_nr; idx++) {
		if (inode->data_vdi_id[idx] == vid) {
			sd_err("ACL %" PRIx32 " already contains VDI %"PRIx32,
			       acl_vid, vid);
			ret = EXIT_FAILURE;
			goto out;
		}
	}

	if (acl_cmd_data.nsid) {
		idx = acl_cmd_data.nsid - 1;
		if (acl_slot_in_use(inode, acl_vid, idx)) {
			sd_err("NSID %"PRIu32" of ACL %"PRIx32" is in use by "
			       "VDI %"PRIx32, acl_cmd_data.nsid, acl_vid,
			       inode->data_vdi_id[idx]);
			ret = EXIT_FAILURE;
			goto out;
		}
	} else {
		for (idx = 0; idx < inode->header.max_data_id_nr; idx++)
			if (!acl_slot_in_use(inode, acl_vid, idx))
				break;
		if (idx >= SD_MAX_NSID) {
			sd_err("ACL %"PRIx32" is full, all %d NSIDs are in use",
			       acl_vid, SD_MAX_NSID);
			ret = EXIT_FAILURE;
			goto out;
		}
	}

	/* Update the ACL VDI mapping table first */
	ret = acl_write_slot(acl_vid, idx, vid);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to update ACL inode %"PRIx64": %s",
		       vid_to_vdi_oid(acl_vid), sd_strerror(ret));
		ret = EXIT_FAILURE;
		goto out;
	}
	inode->data_vdi_id[idx] = vid;

	/* Then the header, so the slot is within max_data_id_nr */
	old_nr = inode->header.max_data_id_nr;
	if (idx >= old_nr)
		inode->header.max_data_id_nr = idx + 1;
	inode->header.vdi_epoch++;
	ret = acl_write_nr(inode, acl_vid);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to update ACL inode %"PRIx64" header: %s",
		       vid_to_vdi_oid(acl_vid), sd_strerror(ret));
		/* beyond max_data_id_nr the slot is ignored */
		if (idx < old_nr && acl_write_slot(acl_vid, idx, 0) !=
		    SD_RES_SUCCESS)
			sd_err("failed to clear ACL slot %"PRIu32, idx);
		ret = EXIT_FAILURE;
		goto out;
	}

	/* And finally alter the ACL of the VDI */
	ret = do_vdi_alter_acl(vdiname, 0, acl_vid);
	if (ret != EXIT_SUCCESS) {
		sd_err("failed to update VDI %s with ACL id",
		       vdiname);
		/* Revert the ACL changes */
		inode->data_vdi_id[idx] = 0;
		inode->header.max_data_id_nr = old_nr;
		if (acl_write_slot(acl_vid, idx, 0) != SD_RES_SUCCESS ||
		    acl_write_nr(inode, acl_vid) != SD_RES_SUCCESS)
			sd_err("failed to revert ACL changes for VDI %s",
			       vdiname);
		goto out;
	}

	if (verbose)
		print_acl_vdi_list(inode, acl_vid);
out:
	free(inode);
	return ret;
}

static int acl_add_member(int argc, char **argv)
{
	const char *aclname = argv[optind++];
	char *member = NULL;
	uint32_t acl_vid;
	struct sd_inode *inode = NULL;
	int ret, i, free_idx = -1, num_entries;

	if (!argv[optind]) {
		sd_err("Please specify the VDI to add");
		return EXIT_USAGE;
	}
	member = argv[optind];
	if (!strlen(member) || strlen(member) > SD_MAX_VDI_LEN) {
		sd_err("Invalid ACL member name '%s'", member);
		return EXIT_USAGE;
	}

	inode = xmalloc(SD_INODE_HEADER_SIZE);
	ret = read_acl_inode(aclname, &acl_vid, inode, SD_INODE_HEADER_SIZE);
	if (ret != SD_RES_SUCCESS) {
		ret = EXIT_FAILURE;
		goto out;
	}

	num_entries = sizeof(inode->header.metadata) / SD_MAX_VDI_LEN;
	for (i = 0; i < num_entries; i++) {
		char *item = (char *)&inode->header.metadata[i * SD_MAX_VDI_LEN];
		if (free_idx < 0 && !strlen(item))
			free_idx = i * SD_MAX_VDI_LEN;
		if (!strcmp(item, member)) {
			sd_err("ACL %" PRIx32 " already contains member %s",
			       acl_vid, member);
			ret = EXIT_FAILURE;
			goto out;
		}
	}
	if (free_idx < 0) {
		sd_err("ACL %" PRIx32 " member list full, cannot add",
		       acl_vid);
		ret = EXIT_FAILURE;
		goto out;
	}

	memcpy(&inode->header.metadata[free_idx], member, strlen(member));

	ret = dog_write_object(vid_to_vdi_oid(acl_vid), 0,
			       &inode->header.metadata[free_idx],
			       (unsigned int)SD_MAX_VDI_LEN,
			       offsetof(struct sd_inode_header,
					metadata[free_idx]),
			       SD_FLAG_CMD_DIRECT | SD_FLAG_CMD_TGT,
			       SD_MAX_COPIES, 0, false);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to update ACL inode %"PRIx64": %s",
		       vid_to_vdi_oid(acl_vid), sd_strerror(ret));
		acl_delete_vdi(member);
		ret = EXIT_FAILURE;
		goto out;
	}

	if (verbose)
		print_acl_member_list(inode, acl_vid);
out:
	free(inode);
	return ret;
}

static struct subcommand acl_add_cmd[] = {
	{"vdi", NULL, NULL, "add VDI to ACL", NULL,
	 CMD_NEED_ARG, acl_add_vdi},
	{"member", NULL, NULL, "add member to ACL", NULL,
	 CMD_NEED_ARG, acl_add_member},
	{NULL},
};

static int acl_add(int argc, char **argv)
{
	return do_generic_subcommand(acl_add_cmd, argc, argv);
}

/*
 * How long 'acl remove vdi' waits for the NVMe targets to unregister the
 * namespace of the VDI, in seconds
 */
#define ACL_UNREGISTER_TIMEOUT 30

/* Write the full inode of ACL 'acl_vid' */
static int write_acl_inode(uint32_t acl_vid, struct sd_inode *inode)
{
	int ret;

	ret = dog_write_object(vid_to_vdi_oid(acl_vid), 0,
			       inode, sizeof(*inode), 0,
			       SD_FLAG_CMD_DIRECT | SD_FLAG_CMD_TGT,
			       SD_MAX_COPIES, 0, false);
	if (ret != SD_RES_SUCCESS)
		sd_err("failed to update ACL inode %"PRIx64": %s",
		       vid_to_vdi_oid(acl_vid), sd_strerror(ret));
	return ret;
}

static int acl_remove_vdi(int argc, char **argv)
{
	const char *aclname = argv[optind++];
	const char *vdiname = NULL;
	uint32_t acl_vid, vid;
	uint32_t old_idx = UINT32_MAX, old_limit, limit, i;
	struct sd_inode *inode = NULL;
	int ret;

	if (!argv[optind]) {
		sd_err("Please specify the VDI to remove");
		return EXIT_USAGE;
	}
	vdiname = argv[optind];

	/* data_vdi_id[] is searched and updated below, so read the full inode */
	inode = xzalloc(sizeof(*inode));
	ret = read_acl_inode(aclname, &acl_vid, inode, sizeof(*inode));
	if (ret != SD_RES_SUCCESS) {
		ret = EXIT_FAILURE;
		goto out;
	}

	/* the VDI is only reachable through the ACL it belongs to */
	ret = find_vdi_name(vdiname, 0, "", acl_vid, &vid);
	if (ret != SD_RES_SUCCESS) {
		if (find_vdi_name(vdiname, 0, "", 0, &vid) == SD_RES_SUCCESS)
			sd_err("ACL %"PRIx32" does not contain VDI %"PRIx32,
			       acl_vid, vid);
		else
			sd_err("Failed to open VDI %s: %s",
			       vdiname, sd_strerror(ret));
		ret = EXIT_FAILURE;
		goto out;
	}
	for (i = 0; i < inode->header.max_data_id_nr; i++) {
		if (inode->data_vdi_id[i] == vid) {
			old_idx = i;
			break;
		}
	}
	if (old_idx == UINT32_MAX) {
		sd_err("ACL %" PRIx32 " does not contain VDI %"PRIx32,
		       acl_vid, vid);
		ret = EXIT_FAILURE;
		goto out;
	}
	old_limit = inode->header.max_data_id_nr;

	/*
	 * Take the VDI out of the ACL's VDI table first, then clear its ACL
	 * id: the reverse of 'acl add vdi'.  The NVMe target of every node
	 * serves the VDIs in this table as namespaces, holding a shared lock
	 * on each, and a locked VDI must not change its ACL.  Removing the
	 * VDI from the table makes the targets unregister the namespace,
	 * which drops their locks, so wait for that before changing the ACL
	 * id.  If the VDI stays locked, e.g. by 'vdi lock', put it back into
	 * the table, which makes the targets register it again.
	 */
	inode->data_vdi_id[old_idx] = 0;
	limit = old_limit;
	if (old_idx == limit - 1) {
		while (limit > 0 && inode->data_vdi_id[limit - 1] == 0)
			limit--;
	}
	inode->header.max_data_id_nr = limit;
	inode->header.vdi_epoch++;
	ret = write_acl_inode(acl_vid, inode);
	if (ret != SD_RES_SUCCESS) {
		ret = EXIT_FAILURE;
		goto out;
	}
	if (acl_cmd_data.force)
		goto done;

	ret = wait_vdi_unlocked(vid, ACL_UNREGISTER_TIMEOUT);
	if (ret != EXIT_SUCCESS) {
		sd_err("VDI %s is still locked, cannot remove it from ACL "
		       "%"PRIx32, vdiname, acl_vid);
		goto restore;
	}
	ret = do_vdi_alter_acl(vdiname, acl_vid, 0);
	if (ret != EXIT_SUCCESS) {
		sd_err("failed to remove ACL id %"PRIx32" from VDI %s",
		       acl_vid, vdiname);
		goto restore;
	}
done:
	ret = EXIT_SUCCESS;
	if (verbose)
		print_acl_vdi_list(inode, acl_vid);
	goto out;
restore:
	inode->data_vdi_id[old_idx] = vid;
	inode->header.max_data_id_nr = old_limit;
	inode->header.vdi_epoch++;
	if (write_acl_inode(acl_vid, inode) != SD_RES_SUCCESS)
		sd_err("VDI %"PRIx32" is left out of the VDIs of ACL %"PRIx32,
		       vid, acl_vid);
	ret = EXIT_FAILURE;
out:
	free(inode);
	return ret;
}

static int acl_remove_member(int argc, char **argv)
{
	const char *aclname = argv[optind++];
	char *member = NULL;
	uint32_t acl_vid;
	struct sd_inode *inode = NULL;
	int ret, i, free_idx = -1;

	if (!argv[optind]) {
		sd_err("Please specify the VDI to add");
		return EXIT_USAGE;
	}
	member = argv[optind];
	if (!strlen(member) || strlen(member) > SD_MAX_VDI_LEN) {
		sd_err("Invalid ACL member name '%s'", member);
		return EXIT_USAGE;
	}

	inode = xmalloc(SD_INODE_HEADER_SIZE);
	ret = read_acl_inode(aclname, &acl_vid, inode, SD_INODE_HEADER_SIZE);
	if (ret != SD_RES_SUCCESS) {
		ret = EXIT_FAILURE;
		goto out;
	}

	for (i = 0; i < sizeof(inode->header.metadata); i += SD_MAX_VDI_LEN) {
		char *item = (char *)&inode->header.metadata[i];
		if (!strcmp(item, member)) {
			memset(item, 0, SD_MAX_VDI_LEN);
			free_idx = i;
			break;
		}
	}
	if (free_idx < 0) {
		sd_err("ACL %" PRIx32 " member %s not found, cannot remove",
		       acl_vid, member);
		ret = EXIT_FAILURE;
		goto out;
	}

	ret = dog_write_object(vid_to_vdi_oid(acl_vid), 0,
			       &inode->header.metadata[free_idx],
			       (unsigned int)SD_MAX_VDI_LEN,
			       offsetof(struct sd_inode_header,
					metadata[free_idx]),
			       SD_FLAG_CMD_DIRECT | SD_FLAG_CMD_TGT,
			       SD_MAX_COPIES, 0, false);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to update ACL inode %"PRIx64" header: %s",
		       vid_to_vdi_oid(acl_vid), sd_strerror(ret));
		ret = EXIT_FAILURE;
		goto out;
	}

	if (verbose)
		print_acl_member_list(inode, acl_vid);
out:
	free(inode);
	return ret;
}

static struct subcommand acl_remove_cmd[] = {
	{"vdi", NULL, NULL, "remove VDI from ACL", NULL,
	 CMD_NEED_ARG, acl_remove_vdi},
	{"member", NULL, NULL, "remove member from ACL", NULL,
	 CMD_NEED_ARG, acl_remove_member},
	{NULL},
};

static int acl_remove(int argc, char **argv)
{
	return do_generic_subcommand(acl_remove_cmd, argc, argv);
}

/*
 * Set or clear SD_VDI_FLAG_DENY: an ACL with the flag set allows no host,
 * even if its member list is empty, and the NVMe target disconnects the
 * controllers of every host.  Set it before removing the last member to
 * tear down a subsystem without a window in which any host may connect.
 */
static int acl_set_deny(const char *aclname, bool deny)
{
	struct sd_inode *inode;
	uint32_t acl_vid, flags;
	int ret;

	inode = xzalloc(SD_INODE_HEADER_SIZE);
	ret = read_acl_inode(aclname, &acl_vid, inode, SD_INODE_HEADER_SIZE);
	if (ret != SD_RES_SUCCESS) {
		free(inode);
		return ret == SD_RES_NO_VDI ? EXIT_MISSING : EXIT_FAILURE;
	}
	flags = inode->header.vdi_flags;
	free(inode);
	if (deny)
		flags |= SD_VDI_FLAG_DENY;
	else
		flags &= ~SD_VDI_FLAG_DENY;

	ret = dog_write_object(vid_to_vdi_oid(acl_vid), 0, &flags,
			       sizeof(flags),
			       offsetof(struct sd_inode_header, vdi_flags),
			       SD_FLAG_CMD_DIRECT | SD_FLAG_CMD_TGT,
			       SD_MAX_COPIES, 0, false);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to update ACL inode %"PRIx64": %s",
		       vid_to_vdi_oid(acl_vid), sd_strerror(ret));
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static int acl_deny(int argc, char **argv)
{
	return acl_set_deny(argv[optind++], true);
}

static int acl_allow(int argc, char **argv)
{
	return acl_set_deny(argv[optind++], false);
}

static struct subcommand acl_cmd[] = {
	{"create", "<aclname>", "fajphrvT", "create an acl",
	 NULL, CMD_NEED_NODELIST|CMD_NEED_ROOT|CMD_NEED_ARG,
	 acl_create, acl_options},
	{"delete", "<aclname>", "fajphrvT", "delete an acl",
	 NULL, CMD_NEED_ROOT|CMD_NEED_ARG,
	 acl_delete, acl_options},
	{"register", "<aclname>", "fajphrvT", "register an ACL owner",
	 NULL, CMD_NEED_ARG, acl_register, acl_options},
	{"unregister", "<aclname>", "fajphrvT", "unregister an ACL owner",
	 NULL, CMD_NEED_ARG, acl_unregister, acl_options},
	{"owner", "<aclname>", "ajprhvT", "list ACL owners",
	 NULL, CMD_NEED_ARG, acl_detail, acl_options},
	{"list", "[aclname]", "ajprhvT", "list images",
	 NULL, 0, acl_list, acl_options},
	{"add", "<aclname> <vdiname>", "fnajprvhT", "add an entry to ACL",
	 acl_add_cmd, CMD_NEED_ARG, acl_add, acl_options},
	{"remove", "<aclname> <vdiname>", "fajprvhT",
	 "remove an entry from ACL", acl_remove_cmd, CMD_NEED_ARG,
	 acl_remove, acl_options},
	{"deny", "<aclname>", "aphT", "deny every host access to the ACL",
	 NULL, CMD_NEED_ARG, acl_deny, acl_options},
	{"allow", "<aclname>", "aphT",
	 "allow the ACL members (any host if none) access again",
	 NULL, CMD_NEED_ARG, acl_allow, acl_options},
	{NULL,},
};

static int acl_parser(int ch, const char *opt)
{
	switch (ch) {
	case 'f':
		acl_cmd_data.force = true;
		break;
	case 'n': {
		char *end;
		unsigned long nsid = strtoul(opt, &end, 0);

		if (*end || !nsid || nsid > SD_MAX_NSID) {
			sd_err("Invalid NSID '%s', must be 1 to %d", opt,
			       SD_MAX_NSID);
			exit(EXIT_USAGE);
		}
		acl_cmd_data.nsid = nsid;
		break;
	}
	}

	return 0;
}

struct command acl_command = {
	"acl",
	acl_cmd,
	acl_parser
};
