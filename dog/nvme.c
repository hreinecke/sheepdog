/*
 * Copyright (C) 2026 Hannes Reinecke, SUSE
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
#include "crypto.h"
#include "base64.h"
#include "crc32.h"

static struct json_object *out_obj;

static struct sd_option nvme_options[] = {
	{'A', "acl", true, "specify a ACL name"},
	{'f', "force", false, "do operation forcibly"},
	{'c', "ctrl_key", false, "use controller key"},
	{'H', "hash", true, "DH-HMAC-CHAP hash: sha256, sha384 or sha512"},
	{'D', "dhgroup", true, "DH-HMAC-CHAP DH group: null, ffdhe2048,\n"
	 "                          ffdhe3072, ffdhe4096, ffdhe6144 or ffdhe8192"},
	{ 0, NULL, false, NULL },
};

static struct nvme_cmd_data {
	char aclname[SD_MAX_VDI_TAG_LEN];
	bool force;
	bool ctrl_key;
	int hash;	/* NVMe hash identifier, 0 if not given */
	int dhgroup;	/* NVMe DH group identifier, -1 if not given */
} nvme_cmd_data = { .dhgroup = -1 };

/* The NVMe DH-HMAC-CHAP hash and DH group identifiers */
static const char * const dhchap_hash_names[] = {
	[1] = "sha256",
	[2] = "sha384",
	[3] = "sha512",
};

static const char * const dhchap_dhgroup_names[] = {
	[0] = "null",
	[1] = "ffdhe2048",
	[2] = "ffdhe3072",
	[3] = "ffdhe4096",
	[4] = "ffdhe6144",
	[5] = "ffdhe8192",
};

/* Accept 'sha256' and 'hmac(sha256)', like a kernel target does */
static int parse_dhchap_hash(const char *name)
{
	char buf[16];

	if (sscanf(name, "hmac(%15[^)])", buf) == 1)
		name = buf;
	for (int i = 1; i < ARRAY_SIZE(dhchap_hash_names); i++)
		if (!strcmp(name, dhchap_hash_names[i]))
			return i;
	return -1;
}

static int parse_dhchap_dhgroup(const char *name)
{
	for (int i = 0; i < ARRAY_SIZE(dhchap_dhgroup_names); i++)
		if (!strcmp(name, dhchap_dhgroup_names[i]))
			return i;
	return -1;
}

static int nvme_create_host(const char *hostnqn, uint32_t *vid)
{
	char buf[SD_MAX_VDI_LEN];
	int ret;
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;

	memset(buf, 0, sizeof(buf));
	pstrcpy(buf, SD_MAX_VDI_LEN, hostnqn);

	sd_init_req(&hdr, SD_OP_NEW_VDI);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = SD_MAX_VDI_LEN;
	hdr.vdi.vdi_size = SD_INODE_SIZE;
	hdr.vdi.vdi_flags = SD_VDI_FLAG_MEMBER;

	ret = dog_exec_req(&sd_nid, &hdr, buf);
	if (ret < 0) {
		sd_err("Failed to create host %s: error %d",
		       hostnqn, ret);
		return SD_RES_EIO;
	}
	if (rsp->result != SD_RES_SUCCESS) {
		sd_err("Failed to create host %s: %s",
		       hostnqn, sd_strerror(rsp->result));
		ret = rsp->result;;
	} else
		*vid = rsp->vdi.vdi_id;

	return ret;
}

static void print_psk_list(struct sd_inode *inode,
			   const char *protocol, const char *aclname)
{
	unsigned int num_entries, i;
	struct nvme_psk_data *psk;

	if (json_output)
		out_obj = json_object_new_array();

	num_entries = sizeof(inode->data_vdi_id) /
		sizeof(struct nvme_psk_data);
	psk = (struct nvme_psk_data *)inode->data_vdi_id;
	for (i = 0; i < num_entries; i++, psk++) {
		char encoded_key[128];

		if (!strlen(psk->protocol))
			break;

		if (strncmp(psk->protocol, protocol, strlen(protocol)))
			continue;
		if (aclname && strlen(aclname) && strcmp(aclname, psk->subsysnqn))
			continue;

		if (!strcmp(protocol, "DHHC")) {
			unsigned long digest;
			uint8_t decoded_key[128];
			char *eptr = NULL;
			size_t encoded_len;

			digest = strtoul(psk->digest, &eptr, 16);
			memcpy(decoded_key, psk->key, psk->key_len);
			memcpy(decoded_key + psk->key_len, &digest, 4);
			encoded_len = base64_encode(decoded_key,
						    psk->key_len + 4,
						    encoded_key);
			encoded_key[encoded_len] = '\0';
		} else
			memcpy(encoded_key, psk->key, psk->key_len);

		if (json_output) {
			struct json_object *psk_obj =
				json_object_new_object();

			JSON_ADD_STRING(psk_obj, "protocol", psk->protocol);
			JSON_ADD_STRING(psk_obj, "hostnqn", psk->hostnqn);
			JSON_ADD_STRING(psk_obj, "subsysnqn", psk->subsysnqn);
			if (strcmp(protocol, "DHHC")) {
				JSON_ADD_STRING(psk_obj, "digest", psk->digest);
				base64_encode(psk->key, psk->key_len,
					      encoded_key);
			}
			JSON_ADD_STRING(psk_obj, "key", encoded_key);
			JSON_ADD_INT(psk_obj, "key_len", psk->key_len);
			if (psk->dhchap_hash &&
			    psk->dhchap_hash < ARRAY_SIZE(dhchap_hash_names))
				JSON_ADD_STRING(psk_obj, "hash",
					dhchap_hash_names[psk->dhchap_hash]);
			if ((psk->flags & NVME_PSK_FLAG_DHGROUP) &&
			    psk->dhchap_dhgroup <
			    ARRAY_SIZE(dhchap_dhgroup_names))
				JSON_ADD_STRING(psk_obj, "dhgroup",
					dhchap_dhgroup_names[psk->dhchap_dhgroup]);
			json_object_array_add(out_obj, psk_obj);
		} else {
			if (!strcmp(protocol, "DHHC"))
				printf("%s:%s:\n", psk->protocol, encoded_key);
			else
				printf("%s %s %s %s\n",
				       psk->protocol, inode->header.name,
				       psk->subsysnqn, psk->digest);
		}
	}
	if (json_output) {
		const char *o = json_object_to_json_string(out_obj);
		printf("%s\n", o);
		json_object_put(out_obj);
	}
}

static int nvme_import_psk(int argc, char **argv)
{
	const char *hostnqn = argv[optind++];
	const char *keydata = NULL;
	unsigned char *configured_key, *retained_key;
	char *psk_identity;
	char *psk_protocol, *psk_subsysnqn, *psk_digest;
	uint32_t acl_vid = LOCK_TYPE_ANY, vid;
	struct sd_inode *inode = NULL;
	int ret, i, num_entries;
	unsigned char version, hmac;
	struct nvme_psk_data *psk, *free_psk = NULL;
	size_t key_len;

	if (!argv[optind]) {
		sd_err("No PSK data present");
		return EXIT_USAGE;
	}
	keydata = argv[optind];

	if (!strlen(nvme_cmd_data.aclname)) {
		sd_err("ACL name not present");
		return EXIT_USAGE;
	}
	if (!strcmp(nvme_cmd_data.aclname, "shared") ||
	    !strcmp(nvme_cmd_data.aclname, "any")) {
		sd_err("Invalid ACL name %s", nvme_cmd_data.aclname);
		return EXIT_USAGE;
	}

	ret = find_vdi_name(nvme_cmd_data.aclname, 0, "", 0, &acl_vid);
	if (ret != SD_RES_SUCCESS) {
		sd_err("Failed to open ACL %s: %s",
		       nvme_cmd_data.aclname, sd_strerror(ret));
		return EXIT_USAGE;
	}

	ret = nvme_import_tls_key(keydata, &version, &hmac,
				  &key_len, &configured_key);
	if (ret < 0) {
		sd_err("Failed to import TLS key: %m");
		return EXIT_USAGE;
	}
	ret = nvme_derive_tls_key(hostnqn, nvme_cmd_data.aclname,
				  1, hmac, configured_key, key_len,
				  &psk_identity, &retained_key);

	psk_protocol = strsep(&psk_identity, " ");
	if (!psk_protocol) {
		sd_err("invalid PSK identity '%s'", psk_identity);
		return EXIT_USAGE;
	}
	if (!strsep(&psk_identity, " ")) {
		sd_err("invalid PSK identity '%s'", psk_identity);
		return EXIT_USAGE;
	}
	psk_subsysnqn = strsep(&psk_identity, " ");
	if (!psk_subsysnqn) {
		sd_err("invalid PSK identity '%s'", psk_identity);
		return EXIT_USAGE;
	}
	psk_digest = strsep(&psk_identity, " ");
	if (!psk_digest) {
		sd_err("invalid PSK identity '%s'", psk_identity);
		return EXIT_USAGE;
	}

	ret = find_vdi_name(hostnqn, 0, "", 0, &vid);
	if (ret != SD_RES_SUCCESS) {
		ret = nvme_create_host(hostnqn, &vid);
		if (ret != SD_RES_SUCCESS) {
			sd_err("Failed to create host %s: %s",
			       hostnqn, sd_strerror(ret));
			return EXIT_USAGE;
		}
	}
	inode = xmalloc(SD_INODE_SIZE);
	ret = dog_read_object(vid_to_vdi_oid(vid), inode,
			      SD_INODE_SIZE, 0, true);
	if (ret != SD_RES_SUCCESS) {
		ret = EXIT_FAILURE;
		goto out;
	}

	num_entries = sizeof(inode->data_vdi_id) /
		sizeof(struct nvme_psk_data);
	psk = (struct nvme_psk_data *)inode->data_vdi_id;
	for (i = 0; i < num_entries; i++) {
		if (!strlen(psk->protocol)) {
			free_psk = psk;
			break;
		}
		if (!strcmp(psk->protocol, psk_protocol) &&
		    !strcmp(psk->subsysnqn, psk_subsysnqn) &&
		    !strcmp(psk->digest, psk_digest)) {
			sd_err("Host %"PRIx32" duplicate PSK for '%s'",
			       vid, psk_subsysnqn);
			ret = EXIT_FAILURE;
			break;
		}
		psk++;
	}
	if (!free_psk) {
		sd_err("Host %" PRIx32 " psk list full (%d entries), cannot add",
		       vid, i);
		ret = EXIT_FAILURE;
		goto out;
	}
	strcpy(free_psk->protocol, psk_protocol);
	strcpy(free_psk->subsysnqn, psk_subsysnqn);
	strcpy(free_psk->digest, psk_digest);
	memcpy(free_psk->key, retained_key, key_len);
	free_psk->key_len = key_len;
	free_psk->hash_len = key_len;
	free_psk->digest_len = strlen(psk_digest);

	ret = dog_write_object(vid_to_vdi_oid(vid), 0,
			       free_psk, sizeof(*free_psk),
			       (char *)free_psk - (char *)inode,
			       SD_FLAG_CMD_DIRECT | SD_FLAG_CMD_TGT |
			       SD_FLAG_CMD_NO_REFCNT,
			       SD_MAX_COPIES, 0, false);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to update host inode %"PRIx64": %s",
		       vid_to_vdi_oid(vid), sd_strerror(ret));
		ret = EXIT_FAILURE;
		goto out;
	}

	if (verbose)
		print_psk_list(inode, "NVMe", NULL);
out:
	free(inode);
	return ret;
}

static int nvme_list_psk(int argc, char **argv)
{
	const char *hostnqn = argv[optind];
	uint32_t acl_vid = LOCK_TYPE_ANY, vid;
	struct sd_inode *inode = NULL;
	int ret;

	if (strlen(nvme_cmd_data.aclname)) {
		if (!strcmp(nvme_cmd_data.aclname, "shared") ||
		    !strcmp(nvme_cmd_data.aclname, "any")) {
			sd_err("Invalid ACL name '%s'",
			       nvme_cmd_data.aclname);
			return EXIT_USAGE;
		}
		ret = find_vdi_name(nvme_cmd_data.aclname,
				    0, "", 0, &acl_vid);
		if (ret != SD_RES_SUCCESS) {
			sd_err("Failed to find ACL %s: %s",
			       nvme_cmd_data.aclname, sd_strerror(ret));
			return EXIT_USAGE;
		}
	}
	ret = find_vdi_name(hostnqn, 0, "", 0, &vid);
	if (ret != SD_RES_SUCCESS) {
		sd_err("Failed to open hostnqn %s with acl %"PRIx32": %s",
		       hostnqn, acl_vid, sd_strerror(ret));
		return EXIT_USAGE;
	}
	inode = xmalloc(SD_INODE_SIZE);
	ret = dog_read_object(vid_to_vdi_oid(vid), inode,
			      SD_INODE_SIZE, 0, true);
	if (ret != SD_RES_SUCCESS)
		ret = EXIT_FAILURE;
	else
		print_psk_list(inode, "NVMe", nvme_cmd_data.aclname);

	free(inode);
	return ret;
}

static struct subcommand psk_modify_cmd[] = {
	{"import", NULL, NULL, "import a TLS PSK", NULL,
	 CMD_NEED_ARG, nvme_import_psk},
	{"list", NULL, NULL, "list existing PSKs", NULL,
	 CMD_NEED_ARG, nvme_list_psk},
	{NULL},
};

static int psk_modify(int argc, char **argv)
{
	return do_generic_subcommand(psk_modify_cmd, argc, argv);
}

static int nvme_import_dhchap(int argc, char **argv)
{
	const char *hostnqn = argv[optind++];
	const char *subsysnqn;
	const char *keydata = NULL;
	char psk_digest[9];
	unsigned char decoded_key[128];
	uint32_t crc = crc32(0L, NULL, 0);
	uint32_t key_crc;
	uint32_t acl_vid, vid;
	struct sd_inode *inode = NULL;
	int ret, i, num_entries;
	unsigned char hmac;
	struct nvme_psk_data *psk, *free_psk = NULL;
	size_t decoded_len, expected_len = 0;

	if (!argv[optind]) {
		sd_err("No PSK data present");
		return EXIT_USAGE;
	}
	keydata = argv[optind];

	if (sscanf(keydata, "DHHC-1:%02hhx:*s", &hmac) != 1) {
		sd_err("Invalid key header '%s'", keydata);
		return EXIT_USAGE;
	}
	switch (hmac) {
	case NVME_HMAC_ALG_NONE:
		break;
	case NVME_HMAC_ALG_SHA2_256:
		if (strlen(keydata) != 59) {
			sd_err("Invalid key length for SHA(256)");
			return EXIT_USAGE;
		}
		expected_len = 32;
		break;
	case NVME_HMAC_ALG_SHA2_384:
		if (strlen(keydata) != 83) {
			sd_err("Invalid key length for SHA(384)");
			return EXIT_USAGE;
		}
		expected_len = 48;
		break;
	case NVME_HMAC_ALG_SHA2_512:
		if (strlen(keydata) != 103) {
			sd_err("Invalid key length for SHA(512)");
			return EXIT_USAGE;
		}
		expected_len = 64;
		break;
	default:
		sd_err("Invalid HMAC identifier %d", hmac);
		return EXIT_USAGE;
	}

       ret = base64_decode(keydata + 10, strlen(keydata) - 11, decoded_key);
	if (ret < 0) {
		sd_err("Base64 decoding failed, error %d", -ret);
		return EXIT_SYSFAIL;
	}
	decoded_len = ret;
	if (decoded_len < 32) {
		sd_err("Base64 decoding failed (%s, size %lu)",
		       keydata + 10, decoded_len);
		return EXIT_SYSFAIL;
	}
	decoded_len -= 4;
	if (expected_len && decoded_len != expected_len) {
		sd_err("Invalid key length %lu, should be %lu",
		       decoded_len, expected_len);
		return EXIT_SYSFAIL;
	}
	crc = crc32(crc, decoded_key, decoded_len);
	key_crc = ((uint32_t)decoded_key[decoded_len]) |
		   ((uint32_t)decoded_key[decoded_len + 1] << 8) |
		   ((uint32_t)decoded_key[decoded_len + 2] << 16) |
		   ((uint32_t)decoded_key[decoded_len + 3] << 24);
	if (key_crc != crc) {
		sd_err("CRC mismatch (key %08x, crc %08x)", key_crc, crc);
		return EXIT_SYSFAIL;
	}
	sprintf(psk_digest, "%08x", crc);
	if (!strlen(nvme_cmd_data.aclname)) {
		sd_err("ACL name not present");
		return EXIT_USAGE;
	}
	if (!strcmp(nvme_cmd_data.aclname, "shared") ||
	    !strcmp(nvme_cmd_data.aclname, "any")) {
		sd_err("Invalid ACL name %s", nvme_cmd_data.aclname);
		return EXIT_USAGE;
	}

	ret = find_vdi_name(nvme_cmd_data.aclname, 0, "", 0, &acl_vid);
	if (ret != SD_RES_SUCCESS) {
		sd_err("Failed to find ACL %s: %s",
		       nvme_cmd_data.aclname, sd_strerror(ret));
		return EXIT_USAGE;
	}

	ret = find_vdi_name(hostnqn, 0, "", 0, &vid);
	if (ret != SD_RES_SUCCESS) {
		ret = nvme_create_host(hostnqn, &vid);
		if (ret != SD_RES_SUCCESS) {
			sd_err("Failed to create host %s: %s",
			       hostnqn, sd_strerror(ret));
			return EXIT_USAGE;
		}
	}
	inode = xmalloc(SD_INODE_SIZE);
	ret = dog_read_object(vid_to_vdi_oid(vid), inode,
			      SD_INODE_SIZE, 0, true);
	if (ret != SD_RES_SUCCESS) {
		ret = EXIT_FAILURE;
		goto out;
	}

	if (nvme_cmd_data.ctrl_key) {
		subsysnqn = hostnqn;
		hostnqn = nvme_cmd_data.aclname;
	} else
		subsysnqn = nvme_cmd_data.aclname;
	/*
	 * sheep uses the first key for the host and the subsystem, so
	 * another one would be ignored; -f replaces it instead, keeping
	 * the hash and the DH group set for it.
	 */
	num_entries = sizeof(inode->data_vdi_id) /
		sizeof(struct nvme_psk_data);
	psk = (struct nvme_psk_data *)inode->data_vdi_id;
	for (i = 0; i < num_entries; i++) {
		if (!strlen(psk->protocol)) {
			free_psk = psk;
			break;
		}
		if (!strncmp(psk->protocol, "DHHC-", 5) &&
		    !strcmp(psk->hostnqn, hostnqn) &&
		    !strcmp(psk->subsysnqn, subsysnqn)) {
			if (!nvme_cmd_data.force) {
				sd_err("Host %"PRIx32" already has a key for "
				       "'%s', use -f to replace it", vid,
				       nvme_cmd_data.aclname);
				ret = EXIT_FAILURE;
				goto out;
			}
			free_psk = psk;
			break;
		}
		psk++;
	}
	if (!free_psk) {
		sd_err("Host %" PRIx32 " dhchap list full (%d entries), cannot add",
		       vid, i);
		ret = EXIT_FAILURE;
		goto out;
	}
	if (strlen(free_psk->protocol)) {
		uint8_t dhchap_hash = free_psk->dhchap_hash;
		uint8_t dhchap_dhgroup = free_psk->dhchap_dhgroup;
		uint8_t flags = free_psk->flags & NVME_PSK_FLAG_DHGROUP;

		memset(free_psk, 0, sizeof(*free_psk));
		free_psk->dhchap_hash = dhchap_hash;
		free_psk->dhchap_dhgroup = dhchap_dhgroup;
		free_psk->flags = flags;
	} else
		memset(free_psk, 0, sizeof(*free_psk));
	strncpy(free_psk->protocol, keydata, 9);
	strcpy(free_psk->hostnqn, hostnqn);
	strcpy(free_psk->subsysnqn, subsysnqn);
	strcpy(free_psk->digest, psk_digest);
	memcpy(free_psk->key, decoded_key, decoded_len);
	free_psk->key_len = decoded_len;
	free_psk->digest_len = strlen(psk_digest);

	ret = dog_write_object(vid_to_vdi_oid(vid), 0,
			       free_psk, sizeof(*free_psk),
			       (char *)free_psk - (char *)inode,
			       SD_FLAG_CMD_DIRECT | SD_FLAG_CMD_TGT |
			       SD_FLAG_CMD_NO_REFCNT,
			       SD_MAX_COPIES, 0, false);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to update host inode %"PRIx64": %s",
		       vid_to_vdi_oid(vid), sd_strerror(ret));
		ret = EXIT_FAILURE;
		goto out;
	}

	if (verbose)
		print_psk_list(inode, "DHHC", NULL);
out:
	free(inode);
	return ret;
}

static int nvme_list_dhchap(int argc, char **argv)
{
	const char *hostnqn = argv[optind];
	uint32_t acl_vid = LOCK_TYPE_ANY, vid;
	struct sd_inode *inode = NULL;
	int ret;

	if (strlen(nvme_cmd_data.aclname)) {
		if (!strcmp(nvme_cmd_data.aclname, "shared")) {
			sd_err("Invalid ACL name '%s'",
			       nvme_cmd_data.aclname);
			return EXIT_USAGE;
		} else if (strcmp(nvme_cmd_data.aclname, "any")) {
			ret = find_vdi_name(nvme_cmd_data.aclname,
					    0, "", 0, &acl_vid);
			if (ret != SD_RES_SUCCESS) {
				sd_err("Failed to find ACL %s: %s",
				       nvme_cmd_data.aclname, sd_strerror(ret));
				return EXIT_USAGE;
			}
		}
	}
	ret = find_vdi_name(hostnqn, 0, "", 0, &vid);
	if (ret != SD_RES_SUCCESS) {
		sd_err("Failed to open hostnqn %s with acl %"PRIx32": %s",
		       hostnqn, acl_vid, sd_strerror(ret));
		return EXIT_USAGE;
	}
	inode = xmalloc(SD_INODE_SIZE);
	ret = dog_read_object(vid_to_vdi_oid(vid), inode,
			      SD_INODE_SIZE, 0, true);
	if (ret != SD_RES_SUCCESS)
		ret = EXIT_FAILURE;
	else
		print_psk_list(inode, "DHHC", nvme_cmd_data.aclname);

	free(inode);
	return ret;
}

/*
 * Set the hash and the DH group the controller selects when the host
 * authenticates to the ACL, which must offer them; otherwise sheep falls
 * back to one the host offers, like a kernel target.  They are stored
 * with the DH-HMAC-CHAP key of the host for the ACL.
 */
static int nvme_set_dhchap(int argc, char **argv)
{
	const char *hostnqn = argv[optind];
	struct nvme_psk_data *psk;
	struct sd_inode *inode;
	unsigned int num_entries, i;
	uint32_t vid;
	int ret;

	if (!strlen(nvme_cmd_data.aclname)) {
		sd_err("ACL name not present");
		return EXIT_USAGE;
	}
	if (!nvme_cmd_data.hash && nvme_cmd_data.dhgroup < 0) {
		sd_err("Specify the hash (-H) or the DH group (-D)");
		return EXIT_USAGE;
	}
	ret = find_vdi_name(hostnqn, 0, "", 0, &vid);
	if (ret != SD_RES_SUCCESS) {
		sd_err("Failed to open host %s: %s", hostnqn,
		       sd_strerror(ret));
		return ret == SD_RES_NO_VDI ? EXIT_MISSING : EXIT_FAILURE;
	}
	inode = xmalloc(SD_INODE_SIZE);
	ret = dog_read_object(vid_to_vdi_oid(vid), inode,
			      SD_INODE_SIZE, 0, true);
	if (ret != SD_RES_SUCCESS) {
		ret = EXIT_FAILURE;
		goto out;
	}

	num_entries = sizeof(inode->data_vdi_id) /
		sizeof(struct nvme_psk_data);
	psk = (struct nvme_psk_data *)inode->data_vdi_id;
	for (i = 0; i < num_entries; i++, psk++) {
		if (!strlen(psk->protocol)) {
			i = num_entries;
			break;
		}
		if (!strncmp(psk->protocol, "DHHC-", 5) &&
		    !strcmp(psk->hostnqn, hostnqn) &&
		    !strcmp(psk->subsysnqn, nvme_cmd_data.aclname))
			break;
	}
	if (i == num_entries) {
		sd_err("Host %s has no DH-HMAC-CHAP key for '%s'",
		       hostnqn, nvme_cmd_data.aclname);
		ret = EXIT_MISSING;
		goto out;
	}

	if (nvme_cmd_data.hash)
		psk->dhchap_hash = nvme_cmd_data.hash;
	if (nvme_cmd_data.dhgroup >= 0) {
		psk->dhchap_dhgroup = nvme_cmd_data.dhgroup;
		psk->flags |= NVME_PSK_FLAG_DHGROUP;
	}
	ret = dog_write_object(vid_to_vdi_oid(vid), 0, psk, sizeof(*psk),
			       (char *)psk - (char *)inode,
			       SD_FLAG_CMD_DIRECT | SD_FLAG_CMD_TGT |
			       SD_FLAG_CMD_NO_REFCNT,
			       SD_MAX_COPIES, 0, false);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to update host inode %"PRIx64": %s",
		       vid_to_vdi_oid(vid), sd_strerror(ret));
		ret = EXIT_FAILURE;
	} else
		ret = EXIT_SUCCESS;
out:
	free(inode);
	return ret;
}

static struct subcommand dhchap_modify_cmd[] = {
	{ "import", NULL, NULL, "import a DH-HMAC-CHAP PSK", NULL,
	  CMD_NEED_ARG, nvme_import_dhchap},
	{ "list", NULL, NULL, "list DH-HMAC-CHAP PSKs", NULL,
	  CMD_NEED_ARG, nvme_list_dhchap},
	{ "set", NULL, NULL, "set the DH-HMAC-CHAP hash and DH group", NULL,
	  CMD_NEED_ARG, nvme_set_dhchap},
	{NULL},
};

static int dhchap_modify(int argc, char **argv)
{
	return do_generic_subcommand(dhchap_modify_cmd, argc, argv);
}

static struct subcommand nvme_cmd[] = {
	{"psk", "<hostnqn>", "fajphrvTA", "modify a TLS PSK",
	 NULL, CMD_NEED_ROOT|CMD_NEED_ARG,
	 psk_modify, nvme_options},
	{"dhchap", "<hostnqn>", "cHDfajphrvTA", "modify a DH-HMAC-CHAP secret",
	 NULL, CMD_NEED_ROOT|CMD_NEED_ARG,
	 dhchap_modify, nvme_options},
	{NULL,},
};

static int nvme_parser(int ch, const char *opt)
{
	switch (ch) {
	case 'A':
		pstrcpy(nvme_cmd_data.aclname, SD_MAX_VDI_LEN, opt);
		break;
	case 'f':
		nvme_cmd_data.force = true;
		break;
	case 'c':
		nvme_cmd_data.ctrl_key = true;
		break;
	case 'H':
		nvme_cmd_data.hash = parse_dhchap_hash(opt);
		if (nvme_cmd_data.hash < 0) {
			sd_err("Invalid hash '%s'", opt);
			exit(EXIT_USAGE);
		}
		break;
	case 'D':
		nvme_cmd_data.dhgroup = parse_dhchap_dhgroup(opt);
		if (nvme_cmd_data.dhgroup < 0) {
			sd_err("Invalid DH group '%s'", opt);
			exit(EXIT_USAGE);
		}
		break;
	}

	return 0;
}

struct command nvme_command = {
	"nvme",
	nvme_cmd,
	nvme_parser
};
