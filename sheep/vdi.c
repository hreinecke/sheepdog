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

#include "sheep_priv.h"

struct vdi_state_participant {
	enum shared_lock_state state;
	struct node_id nid;
	char owner[SD_MAX_VDI_LEN];
	uint32_t count;
};

struct vdi_state_entry {
	uint32_t vid;
	uint32_t acl;
	unsigned int nr_copies;
	uint8_t block_size_shift;
	bool snapshot;
	bool deleted;
	uint8_t copy_policy;
	uint32_t parent_vid;
	struct rb_node node;

	enum lock_state lock_state;

	/* used for normal locking */
	struct node_id owner;

	/* used for shared locking (iSCSI multipath) */
	int nr_participants;
	struct vdi_state_participant participants[SD_MAX_COPIES];

	/*
	 * An ACL change of the VDI ('dog acl add/remove vdi') is in progress,
	 * the one identified with the cookie, made by the owner node.  See
	 * vdi_set_acl_busy().
	 */
	bool acl_busy;
	uint64_t acl_busy_cookie;
	struct node_id acl_busy_owner;

	/* the NVMe reservation of the namespace, see sheep/resv.c */
	struct vdi_resv_state resv;

	struct vdi_family_member *family_member;
};

static struct rb_root vdi_state_root = RB_ROOT;
static struct sd_rw_lock vdi_state_lock = SD_RW_LOCK_INITIALIZER;

struct vdi_family_member {
	uint32_t vid, parent_vid;
	struct vdi_family_member *parent;
	struct vdi_state_entry *entry;

	struct list_node roots_list; /* only used for root VDIs */

	struct list_head child_list_head;
	struct list_node child_list_node;
};

static LIST_HEAD(vdi_family_roots);
static LIST_HEAD(vdi_family_temporal_orphans);
static struct sd_mutex vdi_family_mutex = SD_MUTEX_INITIALIZER;

static struct vdi_family_member *lookup_vdi_family_member(uint32_t vid,
				  struct vdi_family_member *family_member)
{
	/* FIXME: more effective data structure */
	struct vdi_family_member *vdi;

	if (family_member->vid == vid)
		return family_member;

	list_for_each_entry(vdi, &family_member->child_list_head,
			    child_list_node) {
		struct vdi_family_member *ret;

		ret = lookup_vdi_family_member(vid, vdi);
		if (ret)
			return ret;
	}

	return NULL;
}

static struct vdi_family_member *lookup_family_member(uint32_t vid)
{
	struct vdi_family_member *vdi, *ret;

	list_for_each_entry(vdi, &vdi_family_roots, roots_list) {
		ret = lookup_vdi_family_member(vid, vdi);
		if (ret)
			return ret;
	}

	return NULL;
}

static void update_vdi_family(uint32_t parent_vid,
			      struct vdi_state_entry *entry, bool unordered)
{
	uint32_t vid = entry->vid;
	struct vdi_family_member *new, *vdi, *parent, *tmp;

	sd_mutex_lock(&vdi_family_mutex);

	if (!parent_vid) {
		new = xzalloc(sizeof(*new));
		new->vid = vid;
		new->entry = entry;
		entry->family_member = new;

		INIT_LIST_NODE(&new->roots_list);
		INIT_LIST_HEAD(&new->child_list_head);
		INIT_LIST_NODE(&new->child_list_node);

		list_add_tail(&new->roots_list, &vdi_family_roots);

		sd_debug("new vid %"PRIx32 " is added as a root VDI", vid);
		goto out;
	}

	new = xzalloc(sizeof(*new));
	new->vid = vid;
	new->parent_vid = parent_vid;
	new->entry = entry;
	entry->family_member = new;

	INIT_LIST_NODE(&new->roots_list);
	INIT_LIST_HEAD(&new->child_list_head);
	INIT_LIST_NODE(&new->child_list_node);

	parent = lookup_family_member(parent_vid);
	if (parent) {
		new->parent = parent;
		goto found;
	}

	if (unordered) {
		sd_debug("parent of VID: %"PRIx32" (%"PRIx32") is not"
			 " initialized yet", vid, parent_vid);

		list_add_tail(&new->child_list_node,
			      &vdi_family_temporal_orphans);
		goto ret;
	}

	panic("parent VID: %"PRIx32" not found", parent_vid);

found:
	list_add_tail(&new->child_list_node, &parent->child_list_head);
	sd_debug("new child vid %"PRIx32" is added to parent %"PRIx32
		 " correctly", vid, parent_vid);

out:
	/* correct children from orphan list */

	list_for_each_entry_safe(vdi, tmp, &vdi_family_temporal_orphans,
				 child_list_node) {
		if (vdi->parent_vid != vid)
			continue;

		list_del(&vdi->child_list_node);
		list_add_tail(&vdi->child_list_node, &new->child_list_head);
		vdi->parent = new;

		sd_debug("new vid %"PRIx32" rescued orphan vid %"PRIx32"",
			 vid, vdi->vid);
	}

ret:
	sd_mutex_unlock(&vdi_family_mutex);
}

/*
 * A VDI can become known before its parent does: dog reserves every vid of a
 * cluster snapshot up front and only links the family together once all the
 * objects are loaded.  Move such a member below its parent instead of leaving
 * it a root of its own, otherwise vid recycling collects it in isolation and
 * drops objects which its descendants still share.
 */
static void reparent_vdi_family(uint32_t parent_vid,
				struct vdi_state_entry *entry)
{
	struct vdi_family_member *member = entry->family_member;
	struct vdi_family_member *parent, *vdi;

	sd_mutex_lock(&vdi_family_mutex);

	if (member->parent && member->parent->vid == parent_vid)
		goto out;	/* already linked to this parent */

	parent = lookup_family_member(parent_vid);
	if (!parent) {
		/*
		 * Unlike update_vdi_family() we don't panic here: the parent
		 * vid can come from a cluster snapshot store we have no
		 * control over, and a missing family link only keeps the vid
		 * from being recycled.
		 */
		sd_err("parent VID: %"PRIx32" of VID: %"PRIx32" not found",
		       parent_vid, member->vid);
		goto out;
	}

	for (vdi = parent; vdi; vdi = vdi->parent) {
		if (vdi != member)
			continue;

		sd_err("VID: %"PRIx32" cannot become a child of its own"
		       " descendant %"PRIx32, member->vid, parent_vid);
		goto out;
	}

	if (list_linked(&member->roots_list))
		list_del(&member->roots_list);
	if (list_linked(&member->child_list_node))
		list_del(&member->child_list_node);

	member->parent_vid = parent_vid;
	member->parent = parent;
	list_add_tail(&member->child_list_node, &parent->child_list_head);

	sd_debug("vid %"PRIx32" is moved below its parent %"PRIx32,
		 member->vid, parent_vid);
out:
	sd_mutex_unlock(&vdi_family_mutex);
}

static main_fn struct vdi_family_member *lookup_root(struct vdi_family_member
						     *member)
{
	if (!member->parent)
		return member;

	return lookup_root(member->parent);
}

static main_fn bool is_all_members_deleted(struct vdi_family_member *member)
{
	struct vdi_family_member *child;

	if (!member->entry->deleted)
		return false;

	list_for_each_entry(child, &member->child_list_head, child_list_node) {
		if (!is_all_members_deleted(child))
			return false;
	}

	return true;
}

/*
 * ec_max_data_strip represent max number of data strips in the cluster. When
 * nr_zones < it, we don't purge the stale objects because for erasure coding,
 * there is only one copy of data.
 */
int ec_max_data_strip;

int sheep_bnode_writer(uint64_t oid, void *mem, unsigned int len,
		       uint64_t offset, uint32_t flags, int copies,
		       int copy_policy, bool create, bool direct)
{
	return sd_write_object(oid, mem, len, offset, create);
}

int sheep_bnode_reader(uint64_t oid, void **mem, unsigned int len,
		       uint64_t offset)
{
	return sd_read_object(oid, *mem, len, offset);
}

static int vdi_state_cmp(const struct vdi_state_entry *a,
			 const struct vdi_state_entry *b)
{
	return intcmp(a->vid, b->vid);
}

static struct vdi_state_entry *vdi_state_search(struct rb_root *root,
						uint32_t vid)
{
	struct vdi_state_entry key = { .vid = vid };

	return rb_search(root, &key, node, vdi_state_cmp);
}

static struct vdi_state_entry *vdi_state_insert(struct rb_root *root,
						struct vdi_state_entry *new)
{
	return rb_insert(root, new, node, vdi_state_cmp);
}

bool vid_is_snapshot(uint32_t vid)
{
	struct vdi_state_entry *entry;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	sd_rw_unlock(&vdi_state_lock);

	if (!entry) {
		sd_err("No VDI entry for %" PRIx32 " found", vid);
		return 0;
	}

	return entry->snapshot;
}

bool oid_is_readonly(uint64_t oid)
{
	/* we allow changing snapshot attributes */
	if (!is_data_obj(oid))
		return false;

	return vid_is_snapshot(oid_to_vid(oid));
}

/* Whether this node has the state of VDI 'vid' */
bool vdi_state_exists(uint32_t vid)
{
	bool found;

	sd_read_lock(&vdi_state_lock);
	found = !!vdi_state_search(&vdi_state_root, vid);
	sd_rw_unlock(&vdi_state_lock);
	return found;
}

int get_vdi_copy_number(uint32_t vid)
{
	struct vdi_state_entry *entry;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	sd_rw_unlock(&vdi_state_lock);

	if (!entry) {
		sd_alert("copy number for %" PRIx32 " not found, set %d", vid,
			 sys->cinfo.nr_copies);
		return sys->cinfo.nr_copies;
	}

	return entry->nr_copies;
}

int get_vdi_copy_policy(uint32_t vid)
{
	struct vdi_state_entry *entry;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	sd_rw_unlock(&vdi_state_lock);

	if (!entry) {
		sd_alert("copy policy for %" PRIx32 " not found, set %d", vid,
			 sys->cinfo.copy_policy);
		return sys->cinfo.copy_policy;
	}

	return entry->copy_policy;
}

uint32_t get_vdi_object_size(uint32_t vid)
{
	struct vdi_state_entry *entry;
	uint32_t object_size;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	sd_rw_unlock(&vdi_state_lock);

	if (!entry) {
		object_size = UINT32_C(1) << sys->cinfo.block_size_shift;
		sd_alert("object_size for %" PRIx32 " not found, set %" PRIu32,
			 vid, object_size);
		return object_size;
	}

	object_size = UINT32_C(1) << entry->block_size_shift;
	return object_size;
}

uint8_t get_vdi_block_size_shift(uint32_t vid)
{
	struct vdi_state_entry *entry;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	sd_rw_unlock(&vdi_state_lock);

	if (!entry) {
		sd_alert("block_size_shift for %" PRIx32
			 " not found, set %" PRIu8, vid,
			 sys->cinfo.block_size_shift);
		return sys->cinfo.block_size_shift;
	}

	return entry->block_size_shift;
}

/*
 * The ACL a VDI is already registered with.  Re-registering an existing VDI
 * must not re-file it, so a caller which only means to update some other part
 * of its state passes the recorded ACL back in.
 */
uint32_t get_vdi_acl(uint32_t vid, uint32_t default_acl)
{
	struct vdi_state_entry *entry;
	uint32_t acl = default_acl;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	if (entry)
		acl = entry->acl;
	sd_rw_unlock(&vdi_state_lock);

	if (!entry)
		sd_alert("ACL for %" PRIx32 " not found, set %" PRIx32,
			 vid, default_acl);

	return acl;
}

int get_obj_copy_number(uint64_t oid, int nr_zones)
{
	return min(get_vdi_copy_number(oid_to_vid(oid)), nr_zones);
}

int get_req_copy_number(struct request *req)
{
	int nr_copies;

	nr_copies = min((int)req->rq.obj.copies, req->vinfo->nr_zones);
	if (!nr_copies)
		nr_copies = get_obj_copy_number(req->rq.obj.oid,
						req->vinfo->nr_zones);

	return nr_copies;
}

static int do_add_vdi_state(uint32_t vid, uint32_t acl, int nr_copies,
			    bool snapshot, uint8_t cp, uint8_t block_size_shift,
			    uint32_t parent_vid, bool unordered)
{
	struct vdi_state_entry *entry, *old;

	entry = xzalloc(sizeof(*entry));
	entry->vid = vid;
	entry->acl = acl;
	entry->nr_copies = nr_copies;
	entry->snapshot = snapshot;
	entry->copy_policy = cp;
	entry->block_size_shift = block_size_shift;
	entry->parent_vid = parent_vid;

	entry->lock_state = LOCK_STATE_UNLOCKED;
	memset(&entry->owner, 0, sizeof(struct node_id));

	if (cp) {
		int d;
		static struct sd_mutex m = SD_MUTEX_INITIALIZER;

		ec_policy_to_dp(cp, &d, NULL);

		sd_mutex_lock(&m);
		ec_max_data_strip = max(d, ec_max_data_strip);
		sd_mutex_unlock(&m);
	}

	sd_debug("%" PRIx32 ", acl %" PRIx32 ", copies %d, copy policy%d, bss %"PRIu8", parent %"PRIx32,
		 vid, acl, nr_copies, cp, block_size_shift, parent_vid);

	sd_write_lock(&vdi_state_lock);
	old = vdi_state_insert(&vdi_state_root, entry);
	if (old) {
		free(entry);
		entry = old;
		entry->nr_copies = nr_copies;
		entry->snapshot = snapshot;
		entry->copy_policy = cp;
		entry->block_size_shift = block_size_shift;

		if (entry->acl != acl) {
			sd_warn("caution, updating ACL of VID: %" PRIx32" (old ACL %" PRIx32 ", new ACL %" PRIx32 ")",
				entry->vid, entry->acl, acl);
			entry->acl = acl;
		}
		if (parent_vid) {
			if (!snapshot)
				sd_warn("caution, updating parent VID of VID: %"
					PRIx32 " (old parent VID: %" PRIx32
					", new parent VID: %"PRIx32 ")", vid,
					entry->parent_vid, parent_vid);

			entry->parent_vid = parent_vid;
		}
	}

	if (sys->cinfo.flags & SD_CLUSTER_FLAG_RECYCLE_VID) {
		/*
		 * A vid can be registered without a parent and be told about
		 * its parent only later on, so keep the family tree in sync
		 * instead of building it once and for all.
		 */
		if (!entry->family_member)
			update_vdi_family(parent_vid, entry, unordered);
		else if (parent_vid)
			reparent_vdi_family(parent_vid, entry);
	}

	sd_rw_unlock(&vdi_state_lock);

	return SD_RES_SUCCESS;
}

int add_vdi_state(uint32_t vid, uint32_t acl, int nr_copies, bool snapshot,
		  uint8_t cp, uint8_t block_size_shift, uint32_t parent_vid)
{
	return do_add_vdi_state(vid, acl, nr_copies, snapshot, cp,
				block_size_shift, parent_vid, false);
}

int add_vdi_state_unordered(uint32_t vid, uint32_t acl, int nr_copies,
		bool snapshot, uint8_t cp, uint8_t block_size_shift,
		uint32_t parent_vid)
{
	return do_add_vdi_state(vid, acl, nr_copies, snapshot, cp,
				block_size_shift, parent_vid, true);
}

int fill_vdi_state_list(const struct sd_req *hdr,
			struct sd_rsp *rsp, void *data)
{
#define DEFAULT_VDI_STATE_COUNT 512
	int last = 0, end = DEFAULT_VDI_STATE_COUNT;
	struct vdi_state_entry *entry;
	struct vdi_state *vs = xzalloc(end * sizeof(struct vdi_state));

	sd_read_lock(&vdi_state_lock);
	rb_for_each_entry(entry, &vdi_state_root, node) {
		if (last >= end) {
			end *= 2;
			vs = xrealloc(vs, end * sizeof(struct vdi_state));
		}

		vs[last].vid = entry->vid;
		vs[last].acl = entry->acl;
		vs[last].nr_copies = entry->nr_copies;
		vs[last].snapshot = entry->snapshot;
		vs[last].deleted = entry->deleted;
		vs[last].copy_policy = entry->copy_policy;
		vs[last].block_size_shift = entry->block_size_shift;
		vs[last].lock_state = entry->lock_state;
		vs[last].lock_owner = entry->owner;
		vs[last].nr_participants = entry->nr_participants;
		vs[last].parent_vid = entry->parent_vid;
		for (int i = 0; i < vs[last].nr_participants; i++) {
			vs[last].participants_state[i] =
				entry->participants[i].state |
				(entry->participants[i].count << 8);
			vs[last].participants[i] = entry->participants[i].nid;
		}
		vs[last].acl_busy = entry->acl_busy;
		vs[last].acl_busy_cookie = entry->acl_busy_cookie;
		vs[last].acl_busy_owner = entry->acl_busy_owner;
		vs[last].resv = entry->resv;

		last++;
	}
	sd_rw_unlock(&vdi_state_lock);

	if (hdr->data_length < last * sizeof(struct vdi_state)) {
		free(vs);
		sd_warn("response buffer length %u too small, need %lu",
			hdr->data_length, last * sizeof(struct vdi_state));
		return SD_RES_BUFFER_SMALL;
	}

	rsp->data_length = last * sizeof(struct vdi_state);
	memcpy(data, vs, rsp->data_length);
	free(vs);
	return SD_RES_SUCCESS;
}

static struct vdi_state *fill_vdi_state_list_with_alloc(int *result_nr)
{
	struct vdi_state *vs;
	struct vdi_state_entry *entry;
	int i = 0, nr = 0;

	sd_read_lock(&vdi_state_lock);
	rb_for_each_entry(entry, &vdi_state_root, node) {
		nr++;
	}

	vs = xcalloc(nr, sizeof(*vs));
	rb_for_each_entry(entry, &vdi_state_root, node) {
		vs[i].vid = entry->vid;
		vs[i].acl = entry->acl;
		vs[i].nr_copies = entry->nr_copies;
		vs[i].snapshot = entry->snapshot;
		vs[i].deleted = entry->deleted;
		vs[i].copy_policy = entry->copy_policy;
		vs[i].block_size_shift = entry->block_size_shift;
		vs[i].lock_state = entry->lock_state;
		vs[i].lock_owner = entry->owner;
		vs[i].nr_participants = entry->nr_participants;
		for (int j = 0; j < vs[i].nr_participants; j++) {
			vs[i].participants_state[j] =
				entry->participants[j].state |
				(entry->participants[j].count << 8);
			vs[i].participants[j] = entry->participants[j].nid;
		}
		vs[i].acl_busy = entry->acl_busy;
		vs[i].acl_busy_cookie = entry->acl_busy_cookie;
		vs[i].acl_busy_owner = entry->acl_busy_owner;
		vs[i].resv = entry->resv;

		sd_assert(i < nr);
		i++;
	}

	sd_rw_unlock(&vdi_state_lock);

	*result_nr = nr;
	return vs;
}

int fill_vdi_lock_state(const struct sd_req *hdr,
			struct sd_rsp *rsp, void *data)
{
	struct vdi_state_entry *entry;
	size_t data_length = 0;
	int ret = SD_RES_SUCCESS;
	uint32_t nr_entries;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, hdr->vdi_lock.vid);
	if (!entry) {
		ret = SD_RES_NO_VDI;
		goto out;
	}
	/*
	 * Only gate visibility by ACL when the lock actually has an
	 * owning ACL. A normal/exclusive or plain shared lock never
	 * records one (entry->acl stays 0), so any caller may see who
	 * holds it; only an ACL-type lock needs the caller's -A to
	 * match.
	 */
	if (entry->acl && hdr->vdi_lock.acl != LOCK_TYPE_ANY &&
	    hdr->vdi_lock.acl != entry->acl) {
		ret = SD_RES_VDI_NOT_LOCKED;
		goto out;
	}

	nr_entries = entry->nr_participants;

	if (!hdr->data_length)
		goto out;

	if (entry->lock_state == LOCK_STATE_LOCKED) {
		struct vdi_lock_state *vs = data;

		vs->vid = hdr->vdi_lock.vid;
		vs->count = 1;
		vs->owner[0] = '\0';
		vs->sender = entry->owner;
		vs->state = 0;
		data_length = sizeof(*vs);
		nr_entries = 1;
	} else {
		struct vdi_lock_state *vs = data;
		for (uint32_t i = 0; i < nr_entries; i++) {
			if (hdr->vdi_lock.index != UINT32_MAX &&
			    hdr->vdi_lock.index != i)
				continue;
			data_length += sizeof(*vs);
			if (hdr->data_length < data_length)
				continue;

			vs->vid = entry->vid;
			vs->acl = entry->acl;
			vs->index = i;
			vs->count = entry->participants[i].count;
			strcpy(vs->owner, entry->participants[i].owner);
			vs->sender = entry->participants[i].nid;
			vs->state = entry->participants[i].state;
			vs++;
		}
	}
out:
	sd_rw_unlock(&vdi_state_lock);
	if (ret != SD_RES_SUCCESS)
		return ret;

	if (hdr->data_length < data_length) {
		sd_warn("response buffer length %u too small, need %lu",
			hdr->data_length, data_length);
		return SD_RES_BUFFER_SMALL;
	}
	rsp->vdi_lock.count = nr_entries;
	rsp->vdi_lock.state = entry->lock_state;
	rsp->data_length = data_length;
	return SD_RES_SUCCESS;
}

static inline bool vdi_is_deleted(struct sd_inode *inode)
{
	return *inode->header.name == '\0';
}

int vdi_exist(uint32_t vid)
{
	struct sd_inode_header *hdr;
	int ret;

	/* The name tells, don't read the 12MB of data_vdi_id[] and gref[] */
	hdr = xzalloc(sizeof(*hdr));
	ret = sd_read_object(vid_to_vdi_oid(vid), (char *)hdr,
			     sizeof(*hdr), 0);
	if (ret != SD_RES_SUCCESS) {
		sd_err("fail to read vdi inode (%" PRIx32 ")", vid);
		ret = 0;
		goto out;
	}

	ret = hdr->name[0] != '\0';
out:
	free(hdr);
	return ret;
}

static bool is_valid_shared_state(struct vdi_state_entry *entry)
{
	struct node_id *current_owner = NULL;	/* modified */

	for (int i = 0; i < entry->nr_participants; i++) {
		enum shared_lock_state state = entry->participants[i].state;

		if (state == SHARED_LOCK_STATE_MODIFIED) {
			if (current_owner) {
				sd_err("invalid shared state, two (or more)"
				       " nodes are owning VDI %"PRIx32":"
				       " %s and %s", entry->vid,
				       node_id_to_str(current_owner, false),
				       node_id_to_str(&entry->participants[i].nid, false));

				return false;
			}

			current_owner = &entry->participants[i].nid;
		}
	}

	return true;
}

static bool is_modified(struct vdi_state_entry *entry)
{
	if (!is_valid_shared_state(entry))
		panic("invalid shared state");

	for (int i = 0; i < entry->nr_participants; i++) {
		if (SHARED_LOCK_STATE_MODIFIED == entry->participants[i].state)
			return true;
	}

	return false;
}

static int add_participant(struct vdi_state_entry *entry,
			   struct vdi_lock_state *ls)
{
	int idx, free_idx = -1;

	if (entry->lock_state == LOCK_STATE_UNLOCKED) {
		sd_assert(!entry->nr_participants);

		sd_debug("%s (%s) is the first owner of %"PRIx32,
			 node_id_to_str(&ls->sender, false),
			 ls->owner, entry->vid);

		entry->nr_participants = 1;
		strcpy(entry->participants[0].owner, ls->owner);
		memcpy(&entry->participants[0].nid, &ls->sender,
		       sizeof(struct node_id));
		entry->participants[0].state = SHARED_LOCK_STATE_MODIFIED;
		entry->lock_state = LOCK_STATE_SHARED;
		entry->participants[0].count = 1;
		ls->index = 0;
		ls->count = entry->participants[0].count;
		return SD_RES_SUCCESS;
	}

	sd_assert(entry->lock_state == LOCK_STATE_SHARED);
	sd_assert(0 < entry->nr_participants);

	if (entry->nr_participants == SD_MAX_COPIES) {
		sd_err("VDI: %"PRIx32 " already has SD_MAX_COPIES participants",
			entry->vid);
		return SD_RES_NO_SPACE;
	}

	for (idx = 0; idx < entry->nr_participants; idx++) {
		if (!entry->participants[idx].count) {
			free_idx = idx;
			continue;
		}
		if (strcmp(entry->participants[idx].owner, ls->owner))
			continue;
		if (node_id_cmp(&entry->participants[idx].nid, &ls->sender))
			continue;

		entry->participants[idx].count++;
		ls->index = idx;
		ls->count = entry->participants[idx].count;

		sd_debug("participant %s (%s) added to  VID: %"PRIx32
			 ", index %d, state %d, count %d",
			 node_id_to_str(&entry->participants[idx].nid, false),
			 entry->participants[idx].owner,
			 idx, entry->vid, entry->participants[idx].state,
			 entry->participants[idx].count);
		return SD_RES_SUCCESS;
	}
	if (free_idx == -1) {
		free_idx = entry->nr_participants;
		entry->nr_participants++;
	}
	strcpy(entry->participants[free_idx].owner, ls->owner);
	memcpy(&entry->participants[free_idx].nid, &ls->sender,
	       sizeof(ls->sender));
	entry->participants[free_idx].state =
		is_modified(entry) ?
		SHARED_LOCK_STATE_INVALIDATED : SHARED_LOCK_STATE_SHARED;
	entry->participants[free_idx].count = 1;
	ls->index = free_idx;
	ls->count = entry->participants[ls->index].count;

	sd_debug("new participant %s (%s) joined to VID: %"PRIx32
		 ", index %d, state is %d",
		 node_id_to_str(&entry->participants[free_idx].nid, false),
		 entry->participants[free_idx].owner, free_idx,
		 entry->vid, entry->participants[free_idx].state);

	return SD_RES_SUCCESS;
}

static int del_participant(struct vdi_state_entry *entry,
			   struct vdi_lock_state *ls)
{
	int idx = -1;

	if (entry->nr_participants == 0)
		return SD_RES_VDI_NOT_LOCKED;

	for (int i = 0; i < entry->nr_participants; i++) {
		if (strcmp(entry->participants[i].owner, ls->owner))
			continue;
		if (!node_id_cmp(&entry->participants[i].nid, &ls->sender)) {
			idx = i;
			break;
		}
	}

	if (idx == -1)
		return SD_RES_VDI_NOT_LOCKED;

	entry->participants[idx].count--;
	if (entry->participants[idx].count) {
		ls->index = idx;
		ls->count = entry->participants[idx].count;
		return SD_RES_SUCCESS;
	}
	memset(&entry->participants[idx].owner, 0, SD_MAX_VDI_LEN);
	memset(&entry->participants[idx].nid, 0, sizeof(struct node_id));
	entry->participants[idx].count = 0;
	entry->participants[idx].state = 0;

	if (idx == entry->nr_participants - 1) {
		while (idx >= 0 && entry->participants[idx].count == 0) {
			entry->nr_participants--;
			idx--;
		}
	}

	ls->index = 0;
	ls->count = 0;

	if (!entry->nr_participants) {
		sd_debug("participant: %s (%s) is deleted, "
			 "no current participants",
			 node_id_to_str(&ls->sender, false), ls->owner);
		goto out;
	}
	sd_debug("participant: %s (%s) is deleted, "
		 "current participants are below:",
		 node_id_to_str(&ls->sender, false), ls->owner);
	for (int i = 0; i < entry->nr_participants; i++) {
		if (entry->participants[i].count) {
			sd_debug("%d: %s (%s) count %d", i,
				 node_id_to_str(&entry->participants[i].nid, false),
				 entry->participants[i].owner,
				 entry->participants[i].count);
		} else {
			sd_debug("%d: <empty>", i);
		}
	}
out:
	if (!entry->nr_participants) {
		entry->lock_state = LOCK_STATE_UNLOCKED;
		/*
		 * Only clear the synthetic LOCK_TYPE_SHARED marker
		 * vdi_lock() records for a VDI with no real ACL; a real
		 * ACL id must persist as the VDI's ACL membership.
		 */
		if (entry->acl == LOCK_TYPE_SHARED)
			entry->acl = 0;
	}
	return SD_RES_SUCCESS;
}

int vdi_lock(struct vdi_lock_state *ls)
{
	struct vdi_state_entry *entry;
	int ret = SD_RES_NO_VDI;

	sd_write_lock(&vdi_state_lock);

	entry = vdi_state_search(&vdi_state_root, ls->vid);
	if (!entry) {
		sd_err("no vdi state entry of %"PRIx32" found", ls->vid);
		goto out;
	}

	if (ls->acl == LOCK_TYPE_NORMAL) {
		/*
		 * entry->acl == LOCK_TYPE_SHARED just means a plain shared
		 * lock is currently in effect, not that a real ACL is
		 * required; let that fall through to the lock_state switch
		 * below, which reports it as already locked.
		 */
		if (entry->acl && entry->acl != LOCK_TYPE_SHARED) {
			sd_info("VDI %"PRIx32" can only be locked with ACL %"PRIx32,
				ls->vid, entry->acl);
			ret = SD_RES_VDI_DENIED;
			goto out;
		}

		switch (entry->lock_state) {
		case LOCK_STATE_UNLOCKED:
			entry->lock_state = LOCK_STATE_LOCKED;
			memcpy(&entry->owner, &ls->sender, sizeof(ls->sender));
			sd_info("VDI %"PRIx32" is now locked", ls->vid);
			ret = SD_RES_SUCCESS;
			goto out;
		case LOCK_STATE_LOCKED:
			sd_info("VDI %"PRIx32" is already locked",
				ls->vid);
			ret = SD_RES_VDI_LOCKED;
			break;
		case LOCK_STATE_SHARED:
			sd_info("VDI %"PRIx32" is already locked by %"PRIx32,
				ls->vid, entry->acl);
			ret = SD_RES_VDI_LOCKED;
			break;
		default:
			sd_alert("lock state of VDI (%"PRIx32") is unknown: %d",
				 ls->vid, entry->lock_state);
			ret = SD_RES_SYSTEM_ERROR;
			break;
		}
	} else {		/* LOCK_TYPE_SHARED */
		switch (entry->lock_state) {
		case LOCK_STATE_UNLOCKED:
		case LOCK_STATE_SHARED:
			if (entry->acl && entry->acl != ls->acl) {
				sd_info("VDI %"PRIx32" is already locked by %"PRIx32,
					ls->vid, entry->acl);
				ret = SD_RES_VDI_DENIED;
				break;
			}
			/*
			 * A VDI with no real ACL (entry->acl == 0) records
			 * the type of the shared lock currently in effect,
			 * so 'lock detail' can report LOCK_TYPE_SHARED
			 * instead of looking unlocked/normal. del_participant()
			 * clears it back to 0 once the last participant
			 * leaves. VDIs with a real ACL already have
			 * entry->acl == ls->acl here, so this is a no-op
			 * for them.
			 */
			if (!entry->acl)
				entry->acl = ls->acl;
			ret = add_participant(entry, ls);
			break;
		case LOCK_STATE_LOCKED:
			sd_info("VDI %"PRIx32" is already locked as normal"
				" mode", ls->vid);
			ret = SD_RES_VDI_LOCKED;
			break;
		default:
			sd_alert("lock state of VDI (%"PRIx32") is unknown: %d",
				 ls->vid, entry->lock_state);
			break;
		}
	}

out:
	sd_rw_unlock(&vdi_state_lock);
	return ret;
}

int vdi_unlock(struct vdi_lock_state *ls)
{
	struct vdi_state_entry *entry;
	int ret = SD_RES_NO_VDI;

	sd_write_lock(&vdi_state_lock);

	entry = vdi_state_search(&vdi_state_root, ls->vid);
	if (!entry) {
		sd_err("no vdi state entry of %"PRIx32" found", ls->vid);
		goto out;
	}

	if (ls->acl == LOCK_TYPE_NORMAL) {
		switch (entry->lock_state) {
		case LOCK_STATE_UNLOCKED:
			sd_err("unlocking unlocked VDI: %"PRIx32, ls->vid);
			ret = SD_RES_INVALID_PARMS;
			break;
		case LOCK_STATE_LOCKED:
			if (memcmp(&entry->owner, &ls->sender,
				   sizeof(ls->sender))) {
				sd_err("permission denied "
				       "unlocking VDI: %"PRIx32, ls->vid);
				ret = SD_RES_VDI_DENIED;
			} else {
				entry->lock_state = LOCK_STATE_UNLOCKED;
				memset(&entry->owner, 0,
				       sizeof(entry->owner));
				ret = SD_RES_SUCCESS;
			}
			break;
		default:
			sd_alert("lock state of VDI (%"PRIx32") is unknown: %d",
				 ls->vid, entry->lock_state);
			ret = SD_RES_SYSTEM_ERROR;
			break;
		}
	} else {		/* LOCK_TYPE_SHARED */
		switch (entry->lock_state) {
		case LOCK_STATE_UNLOCKED:
			sd_info("unlocking unlocked VDI: %"PRIx32, ls->vid);
			ret = SD_RES_VDI_NOT_LOCKED;
			break;
		case LOCK_STATE_SHARED:
			if (entry->acl && ls->acl != entry->acl) {
				sd_info("VDI %"PRIx32" is locked by %"PRIx32,
					ls->vid, entry->acl);
				ret = SD_RES_VDI_DENIED;
			} else {
				ret = del_participant(entry, ls);
				if (ret != SD_RES_SUCCESS)
					sd_err("failed to unlock VDI: "
					       "%"PRIx32", error %s",
					       ls->vid, sd_strerror(ret));
			}
			break;
		case LOCK_STATE_LOCKED:
			sd_alert("VDI %"PRIx32" is exclusively locked",
				 ls->vid);
			ret = SD_RES_VDI_LOCKED;
			break;
		default:
			sd_alert("lock state of VDI (%"PRIx32") is unknown: %d",
				 ls->vid, entry->lock_state);
			ret = SD_RES_SYSTEM_ERROR;
			break;
		}
	}
out:
	sd_rw_unlock(&vdi_state_lock);
	return ret;
}

/*
 * Check if the ACL of a VDI can be changed.  Called on the node which is
 * handling SD_OP_ALTER_VDI_ACL before the inode object is rewritten.
 */
int vdi_can_alter_acl(uint32_t vid, uint32_t acl)
{
	struct vdi_state_entry *entry;
	int ret = SD_RES_NO_VDI;

	sd_read_lock(&vdi_state_lock);

	entry = vdi_state_search(&vdi_state_root, vid);
	if (!entry) {
		sd_err("no vdi state entry of %"PRIx32" found", vid);
		goto out;
	}

	if (entry->acl != acl) {
		sd_info("VDI %"PRIx32" belongs to ACL %"PRIx32", not %"PRIx32,
			vid, entry->acl, acl);
		ret = SD_RES_VDI_DENIED;
		goto out;
	}

	if (entry->lock_state != LOCK_STATE_UNLOCKED) {
		sd_info("VDI %"PRIx32" is locked, cannot alter its ACL", vid);
		ret = SD_RES_VDI_LOCKED;
		goto out;
	}

	ret = SD_RES_SUCCESS;
out:
	sd_rw_unlock(&vdi_state_lock);
	return ret;
}

/*
 * Apply the ACL of an already rewritten inode object to the VDI state.  The
 * inode object is authoritative here, so the new ACL is applied even if this
 * node disagrees about the old one.
 */
int vdi_alter_acl(uint32_t vid, uint32_t old_acl, uint32_t new_acl)
{
	struct vdi_state_entry *entry;
	int ret = SD_RES_NO_VDI;

	sd_write_lock(&vdi_state_lock);

	entry = vdi_state_search(&vdi_state_root, vid);
	if (!entry) {
		sd_err("no vdi state entry of %"PRIx32" found", vid);
		goto out;
	}

	if (entry->acl == new_acl) {
		sd_debug("VDI %"PRIx32" already has ACL %"PRIx32,
			 vid, new_acl);
		ret = SD_RES_SUCCESS;
		goto out;
	}
	if (entry->acl != old_acl)
		sd_warn("VDI %"PRIx32" has ACL %"PRIx32", expected %"PRIx32,
			vid, entry->acl, old_acl);

	sd_info("ACL of VDI %"PRIx32" is set to %"PRIx32", the old one was %"
		PRIx32, vid, new_acl, entry->acl);
	entry->acl = new_acl;
	/*
	 * The namespace is gone from the old subsystem, and with it its
	 * reservation, like when a kernel target disables a namespace.
	 */
	resv_reset(&entry->resv);
	ret = SD_RES_SUCCESS;
out:
	sd_rw_unlock(&vdi_state_lock);
	return ret;
}

/*
 * Mark an ACL change of the VDI as in progress, by the gateway making it
 * (see sheep/acl.c): two changes of the same VDI must not interleave.
 *
 * Runs on every node in the same order (SD_OP_VDI_ACL_BUSY is a cluster
 * operation), so all nodes agree on who got the VDI.  The cookie identifies
 * the change.  Marking the VDI again with the same cookie succeeds, so the
 * gateway can retry after an SD_RES_AGAIN which the other nodes did not see
 * (see cluster_vdi_acl_busy()), and so can the gateway which made the
 * change end it, not any other.
 */
int vdi_set_acl_busy(uint32_t vid, uint64_t cookie,
		     const struct node_id *owner)
{
	struct vdi_state_entry *entry;
	int ret = SD_RES_NO_VDI;

	sd_write_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	if (!entry) {
		sd_err("no vdi state entry of %"PRIx32" found", vid);
		goto out;
	}
	if (entry->acl_busy && entry->acl_busy_cookie != cookie) {
		sd_debug("ACL change of VDI %"PRIx32" by %"PRIx64" (%s) is in "
			 "progress", vid, entry->acl_busy_cookie,
			 node_id_to_str(&entry->acl_busy_owner, false));
		ret = SD_RES_AGAIN;
		goto out;
	}
	entry->acl_busy = true;
	entry->acl_busy_cookie = cookie;
	entry->acl_busy_owner = *owner;
	ret = SD_RES_SUCCESS;
out:
	sd_rw_unlock(&vdi_state_lock);
	return ret;
}

/*
 * End the ACL change of the VDI, if it is the one with the cookie.  Clearing a VDI which isn't busy (any more) succeeds.
 */
int vdi_clear_acl_busy(uint32_t vid, uint64_t cookie)
{
	struct vdi_state_entry *entry;

	sd_write_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	if (entry && entry->acl_busy && entry->acl_busy_cookie == cookie)
		entry->acl_busy = false;
	sd_rw_unlock(&vdi_state_lock);
	return SD_RES_SUCCESS;
}

/* Whether an ACL change of the VDI is in progress, see vdi_set_acl_busy() */
bool vdi_is_acl_busy(uint32_t vid)
{
	struct vdi_state_entry *entry;
	bool busy = false;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	if (entry)
		busy = entry->acl_busy;
	sd_rw_unlock(&vdi_state_lock);
	return busy;
}

/* Whether the VDI is locked, e.g. by the NVMe targets which serve it */
bool vdi_is_locked(uint32_t vid)
{
	struct vdi_state_entry *entry;
	bool locked = false;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	if (entry)
		locked = entry->lock_state != LOCK_STATE_UNLOCKED;
	sd_rw_unlock(&vdi_state_lock);
	return locked;
}

/* A gateway which left can't end its ACL changes */
main_fn void vdi_release_acl_busy(const struct node_id *left)
{
	struct vdi_state_entry *entry;

	sd_write_lock(&vdi_state_lock);
	rb_for_each_entry(entry, &vdi_state_root, node) {
		if (entry->acl_busy &&
		    !node_id_cmp(&entry->acl_busy_owner, left)) {
			sd_info("ACL change of VDI %"PRIx32" by %"PRIx64
				" ended, %s left", entry->vid,
				entry->acl_busy_cookie,
				node_id_to_str(left, false));
			entry->acl_busy = false;
		}
	}
	sd_rw_unlock(&vdi_state_lock);
}

/*
 * Apply the NVMe reservation command 'req' of the host 'hostid', see
 * resv_apply().  Runs on every node in the same order (SD_OP_VDI_RESV).
 */
main_fn int vdi_resv_apply(const struct sd_req *req, const uint8_t *hostid)
{
	struct vdi_state_entry *entry;
	struct resv_events ev = { 0 };
	int ret = SD_RES_NO_VDI;

	sd_write_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, req->resv.vid);
	if (entry)
		ret = resv_apply(&entry->resv, hostid, req, &ev);
	else
		sd_err("no vdi state entry of %"PRIx32" found",
		       req->resv.vid);
	sd_rw_unlock(&vdi_state_lock);
#ifdef HAVE_NVMET
	/* every node notifies the hosts connected to its own target */
	if (ev.nr)
		nvmet_notify_resv(req->resv.vid, &ev);
#endif
	return ret;
}

/*
 * Load the reservation 'rec' of the inode of VDI 'vid', see resv_load().
 * Runs on every node in the same order (SD_OP_VDI_RESV).
 */
main_fn int vdi_resv_load_apply(uint32_t vid,
				const struct vdi_resv_record *rec)
{
	struct vdi_state_entry *entry;
	int ret = SD_RES_NO_VDI;

	sd_write_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	if (entry) {
		if (resv_load(&entry->resv, rec) && entry->resv.nr_regs)
			sd_info("VDI %"PRIx32" has %u registrants, reservation "
				"type %u, from before the power loss", vid,
				entry->resv.nr_regs, entry->resv.rtype);
		ret = SD_RES_SUCCESS;
	} else
		sd_err("no vdi state entry of %"PRIx32" found", vid);
	sd_rw_unlock(&vdi_state_lock);
	return ret;
}

/*
 * Whether the host 'hostid' may read resp. write VDI 'vid', see resv_check().
 * '*seq' is set to the number of changes of the reservation this is checked
 * against, see vdi_resv_drain().  SD_RES_AGAIN means the reservation isn't
 * loaded yet, see vdi_resv_load().
 */
int vdi_resv_check(uint32_t vid, const uint8_t *hostid, bool write,
		   uint32_t *seq)
{
	struct vdi_state_entry *entry;
	int ret = SD_RES_SUCCESS;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	if (entry) {
		ret = entry->resv.loaded ?
			resv_check(&entry->resv, hostid, write) : SD_RES_AGAIN;
		*seq = entry->resv.seq;
	} else
		*seq = 0;
	sd_rw_unlock(&vdi_state_lock);
	return ret;
}

/* A copy of the reservation of VDI 'vid' */
int vdi_resv_get(uint32_t vid, struct vdi_resv_state *rs)
{
	struct vdi_state_entry *entry;
	int ret = SD_RES_NO_VDI;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	if (entry) {
		*rs = entry->resv;
		ret = SD_RES_SUCCESS;
	}
	sd_rw_unlock(&vdi_state_lock);
	return ret;
}

/*
 * VDI 'new_vid' replaces the working VDI 'old_vid' of a namespace, made a
 * snapshot or rolled back: the namespace keeps its reservation.  Runs on
 * every node in the same order (SD_OP_NOTIFY_VDI_ADD).  The snapshot keeps
 * its copy, for a target which still serves it until it switches.
 */
main_fn void vdi_resv_inherit(uint32_t old_vid, uint32_t new_vid)
{
	struct vdi_state_entry *old, *new;

	sd_write_lock(&vdi_state_lock);
	old = vdi_state_search(&vdi_state_root, old_vid);
	new = vdi_state_search(&vdi_state_root, new_vid);
	/*
	 * A reservation not loaded yet gets loaded from the inode of the new
	 * one, see snapshot_vdi()
	 */
	if (old && new && old->resv.loaded) {
		sd_info("VDI %"PRIx32" takes over the reservation of VDI %"
			PRIx32, new_vid, old_vid);
		new->resv = old->resv;
	}
	sd_rw_unlock(&vdi_state_lock);
}

/* Whether VDI 'vid' is a working VDI, not a snapshot */
bool vdi_is_working(uint32_t vid)
{
	struct vdi_state_entry *entry;
	bool working = false;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	if (entry)
		working = !entry->snapshot && !entry->deleted;
	sd_rw_unlock(&vdi_state_lock);
	return working;
}

/*
 * Apply the lock state of a VDI from a checkpoint (see
 * create_vdi_state_checkpoint()) while joining the cluster: that is the
 * lock state every other node has, so take it over as is, whatever kind
 * of lock it is. Except for the ACL: that comes from the inode, which is
 * authoritative (see vdi_alter_acl()) -- just take over the marker
 * vdi_lock() records for a plain shared lock on a VDI without an ACL.
 */
void apply_vdi_lock_state(struct vdi_state *vs)
{
	struct vdi_state_entry *entry;
	int i;

	sd_write_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vs->vid);
	if (!entry) {
		sd_err("no vdi state entry of %"PRIx32" found", vs->vid);
		goto out;
	}
	if (vs->acl == LOCK_TYPE_SHARED && !entry->acl)
		entry->acl = LOCK_TYPE_SHARED;
	else if (vs->acl != entry->acl && vs->acl != LOCK_TYPE_SHARED)
		sd_warn("VDI %"PRIx32" has ACL %"PRIx32", checkpoint has %"
			PRIx32, vs->vid, entry->acl, vs->acl);

	entry->lock_state = vs->lock_state;
	memcpy(&entry->owner, &vs->lock_owner, sizeof(vs->lock_owner));

	entry->nr_participants = vs->nr_participants;
	memset(entry->participants, 0, sizeof(entry->participants));
	for (i = 0; i < vs->nr_participants; i++) {
		entry->participants[i].state = vs->participants_state[i] & 0xF;
		entry->participants[i].count = vs->participants_state[i] >> 8;
		entry->participants[i].nid = vs->participants[i];
	}

	entry->acl_busy = !!vs->acl_busy;
	entry->acl_busy_cookie = vs->acl_busy_cookie;
	entry->acl_busy_owner = vs->acl_busy_owner;
	entry->resv = vs->resv;
out:
	sd_rw_unlock(&vdi_state_lock);
}

/*
 * Operations on the VDI lock state which arrive while this node is joining
 * the cluster and collecting the checkpointed state from the other nodes:
 * they aren't part of the checkpoint, so they are logged, and replayed in
 * order once the checkpoint has been applied (play_logged_vdi_ops()).
 */
enum vdi_op_type {
	VDI_OP_LOCK,
	VDI_OP_UNLOCK,
	VDI_OP_COHERENCE,
	VDI_OP_ACL_BUSY,
	VDI_OP_RESV,
};

static LIST_HEAD(logged_vdi_ops);

struct vdi_op_log {
	enum vdi_op_type type;
	struct vdi_lock_state state;	/* VDI_OP_LOCK, VDI_OP_UNLOCK */
	bool validate;			/* VDI_OP_COHERENCE */
	bool set;			/* VDI_OP_ACL_BUSY */
	uint64_t cookie;		/* VDI_OP_ACL_BUSY */
	struct sd_req req;		/* VDI_OP_RESV */
	/* VDI_OP_RESV: the Host Identifier, or the record of SD_RESV_LOAD */
	uint8_t data[sizeof(struct vdi_resv_record)];

	struct list_node list;
};

static struct vdi_op_log *log_vdi_op(enum vdi_op_type type, uint32_t vid,
				     const struct node_id *sender,
				     const char *owner, uint32_t acl,
				     bool validate)
{
	struct vdi_op_log *op;

	op = xzalloc(sizeof(*op));
	op->type = type;
	op->state.acl = acl;
	op->state.vid = vid;
	memcpy(&op->state.sender, sender, sizeof(*sender));
	if (owner)
		pstrcpy(op->state.owner, sizeof(op->state.owner), owner);
	op->validate = validate;
	INIT_LIST_NODE(&op->list);
	list_add_tail(&op->list, &logged_vdi_ops);
	return op;
}

void log_vdi_op_lock(uint32_t vid, const struct node_id *sender,
		     char *owner, uint32_t acl)
{
	log_vdi_op(VDI_OP_LOCK, vid, sender, owner, acl, false);
}

void log_vdi_op_unlock(uint32_t vid, const struct node_id *sender,
		       char *owner, uint32_t acl)
{
	log_vdi_op(VDI_OP_UNLOCK, vid, sender, owner, acl, false);
}

void log_vdi_op_coherence(uint32_t vid, bool validate,
			  const struct node_id *sender)
{
	log_vdi_op(VDI_OP_COHERENCE, vid, sender, NULL, 0, validate);
}

/*
 * Replay the logged operations exactly the way they would have been
 * executed right away (see cluster_*_vdi_main() and
 * cluster_inode_coherence()), which also applies the same rules about
 * which kind of lock is allowed on which VDI.
 */
void log_vdi_op_acl_busy(uint32_t vid, bool set, uint64_t cookie,
			 const struct node_id *sender)
{
	struct vdi_op_log *op;

	op = log_vdi_op(VDI_OP_ACL_BUSY, vid, sender, NULL, 0, false);
	op->set = set;
	op->cookie = cookie;
}

void log_vdi_op_resv(const struct sd_req *req, const void *data,
		     const struct node_id *sender)
{
	struct vdi_op_log *op;

	op = log_vdi_op(VDI_OP_RESV, req->resv.vid, sender, NULL, 0, false);
	op->req = *req;
	memcpy(op->data, data,
	       min((size_t)req->data_length, sizeof(op->data)));
}

void play_logged_vdi_ops(void)
{
	struct vdi_op_log *op, *tmp;
	int ret = SD_RES_SUCCESS;

	list_for_each_entry_safe(op, tmp, &logged_vdi_ops, list) {
		switch (op->type) {
		case VDI_OP_LOCK:
			ret = vdi_lock(&op->state);
			break;
		case VDI_OP_UNLOCK:
			ret = vdi_unlock(&op->state);
			break;
		case VDI_OP_COHERENCE:
			ret = inode_coherence_update(op->state.vid,
						     op->validate,
						     &op->state.sender);
			break;
		case VDI_OP_ACL_BUSY:
			if (op->set)
				ret = vdi_set_acl_busy(op->state.vid,
						       op->cookie,
						       &op->state.sender);
			else
				ret = vdi_clear_acl_busy(op->state.vid,
							 op->cookie);
			break;
		case VDI_OP_RESV:
			if (op->req.resv.op == SD_RESV_LOAD) {
				ret = vdi_resv_load_apply(op->state.vid,
							  (void *)op->data);
				break;
			}
			ret = vdi_resv_apply(&op->req, op->data);
			/* the outcome is up to the reservation commands */
			if (ret == SD_RES_RESV_CONFLICT ||
			    ret == SD_RES_INVALID_PARMS ||
			    ret == SD_RES_RESV_FULL)
				ret = SD_RES_SUCCESS;
			break;
		}
		if (ret != SD_RES_SUCCESS)
			sd_err("replaying %s of VDI %"PRIx32" from %s failed: %s",
			       op->type == VDI_OP_LOCK ? "lock" :
			       op->type == VDI_OP_UNLOCK ? "unlock" :
			       op->type == VDI_OP_ACL_BUSY ? "ACL busy marker" :
			       op->type == VDI_OP_RESV ? "reservation" :
			       "inode coherence update", op->state.vid,
			       node_id_to_str(&op->state.sender, false),
			       sd_strerror(ret));
		list_del(&op->list);
		free(op);
	}
}

worker_fn bool is_refresh_required(uint32_t vid)
{
	struct vdi_state_entry *entry;
	bool ret = false;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);

	if (!entry) {
		sd_alert("VID: %"PRIx32" doesn't exist", vid);
		goto out;
	}

	if (entry->lock_state != LOCK_STATE_SHARED)
		goto out;

	for (int i = 0; i < entry->nr_participants; i++) {
		if (node_id_cmp(&entry->participants[i].nid,
				&sys->this_node.nid))
			continue;

		if (entry->participants[i].state ==
		    SHARED_LOCK_STATE_INVALIDATED)
			ret = true;
		goto out;
	}

	sd_alert("this node isn't locking VID: %"PRIx32, vid);

out:
	sd_rw_unlock(&vdi_state_lock);

	return ret;
}

worker_fn void validate_myself(uint32_t vid)
{
	struct vdi_state_entry *entry;
	struct sd_req hdr;
	int ret;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);

	if (!entry) {
		sd_alert("VID: %"PRIx32" doesn't exist", vid);
		goto out;
	}

	if (entry->lock_state != LOCK_STATE_SHARED)
		goto out;

	for (int i = 0; i < entry->nr_participants; i++) {
		if (node_id_cmp(&entry->participants[i].nid,
				&sys->this_node.nid))
			continue;

		if (entry->participants[i].state !=
		    SHARED_LOCK_STATE_INVALIDATED)
			goto out;

		goto validate;
	}

	sd_alert("this node isn't locking VID: %"PRIx32, vid);
	goto out;

validate:
	sd_rw_unlock(&vdi_state_lock);

	sd_init_req(&hdr, SD_OP_INODE_COHERENCE);
	hdr.inode_coherence.vid = vid;
	hdr.inode_coherence.validate = 1;
	ret = sheep_exec_req(&sys->this_node.nid, &hdr, NULL);
	if (ret < 0)
		sd_err("failed to execute INODE_COHERENCE: %s",
		       strerror(-ret));
	else if (ret != SD_RES_SUCCESS) {
		sd_err("failed to validate VID: %"PRIx32" by %s: %s",
		       vid, node_to_str(&sys->this_node),
		       sd_strerror(ret));
	}

	return;

out:
	sd_rw_unlock(&vdi_state_lock);
}

worker_fn void invalidate_other_nodes(uint32_t vid)
{
	struct vdi_state_entry *entry;
	struct sd_req hdr;
	int ret;

	sd_read_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);

	if (!entry) {
		sd_alert("VID: %"PRIx32" doesn't exist", vid);
		goto out;
	}

	if (entry->lock_state != LOCK_STATE_SHARED)
		goto out;

	for (int i = 0; i < entry->nr_participants; i++) {
		if (node_id_cmp(&entry->participants[i].nid,
				&sys->this_node.nid))
			continue;

		if (entry->participants[i].state !=
		    SHARED_LOCK_STATE_MODIFIED)
			goto invalidate;

		/* already owned by myself */
		goto out;
	}

	sd_alert("this node isn't locking VID: %"PRIx32, vid);
	goto out;

invalidate:
	sd_rw_unlock(&vdi_state_lock);

	sd_init_req(&hdr, SD_OP_INODE_COHERENCE);
	hdr.inode_coherence.vid = vid;
	hdr.inode_coherence.validate = 0;
	ret = sheep_exec_req(&sys->this_node.nid, &hdr, NULL);
	if (ret < 0) {
		sd_err("failed to execute INODE_COHERENCE: %s",
		       strerror(-ret));
	} else if (ret != SD_RES_SUCCESS) {
		sd_err("failed to validate VID: %"PRIx32" by %s: %s",
		       vid, node_to_str(&sys->this_node),
		       sd_strerror(ret));
	}

	return;

out:
	sd_rw_unlock(&vdi_state_lock);
}

main_fn int inode_coherence_update(uint32_t vid, bool validate,
				   const struct node_id *sender)
{
	struct vdi_state_entry *entry;
	bool invalidated = false;
	int ret = SD_RES_SUCCESS;

	sd_write_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);

	if (!entry) {
		sd_alert("VID: %"PRIx32" doesn't exist", vid);
		ret = SD_RES_NO_VDI;
		goto out;
	}

	/*
	 * Only sent for VDIs under a shared lock, but a cluster message must
	 * not be able to take the node down: should the lock state ever
	 * disagree between nodes, complain instead.
	 */
	if (entry->lock_state != LOCK_STATE_SHARED) {
		sd_err("VID: %"PRIx32" isn't locked shared (state %d), "
		       "ignoring inode coherence update from %s", vid,
		       entry->lock_state, node_id_to_str(sender, false));
		ret = SD_RES_VDI_NOT_LOCKED;
		goto out;
	}

	if (validate) {
		for (int i = 0; i < entry->nr_participants; i++) {
			if (node_id_cmp(&entry->participants[i].nid, sender)
			    && entry->participants[i].state ==
			    SHARED_LOCK_STATE_INVALIDATED)
				/*
				 * don't validate other invalidated, they need
				 * to validate by themselves
				 */
				continue;

			entry->participants[i].state = SHARED_LOCK_STATE_SHARED;
		}
	} else {
		for (int i = 0; i < entry->nr_participants; i++) {
			if (node_id_cmp(&entry->participants[i].nid, sender))
				entry->participants[i].state =
					SHARED_LOCK_STATE_INVALIDATED;
			else {
				entry->participants[i].state =
					SHARED_LOCK_STATE_MODIFIED;
				invalidated = true;
			}
		}

		if (!invalidated) {
			sd_err("%s isn't participating in VID: %"PRIx32,
			       node_id_to_str(sender, false), vid);
			ret = SD_RES_NO_VDI;
		}
	}

out:
	sd_rw_unlock(&vdi_state_lock);
	return ret;
}

main_fn void remove_node_from_participants(const struct node_id *left)
{
	struct vdi_state_entry *entry;

	sd_write_lock(&vdi_state_lock);
	rb_for_each_entry(entry, &vdi_state_root, node) {
		struct vdi_lock_state vs = {};

		memcpy(&vs.owner, left, sizeof(*left));
		del_participant(entry, &vs);
	}
	sd_rw_unlock(&vdi_state_lock);

}

static struct sd_inode *alloc_inode(const struct vdi_iocb *iocb,
				    uint32_t new_snapid, uint32_t new_vid,
				    uint32_t *data_vdi_id,
				    struct generation_reference *gref)
{
	struct sd_inode *new = xzalloc(sizeof(*new));
	unsigned long block_size = (UINT32_C(1) << iocb->block_size_shift);
	uuid_t uuid;

	pstrcpy(new->header.name, sizeof(new->header.name), iocb->name);
	new->header.vdi_id = new_vid;
	new->header.create_time = iocb->time;
	new->header.vdi_size = iocb->size;
	new->header.copy_policy = iocb->copy_policy;
	new->header.store_policy = iocb->store_policy;
	new->header.nr_copies = iocb->nr_copies;
	new->header.acl_id = iocb->acl;
	new->header.vdi_flags = iocb->vdi_flags;
	new->header.block_size_shift =
		find_next_bit(&block_size, BITS_PER_LONG, 0);
	new->header.snap_id = new_snapid;
	uuid_generate(uuid);
	memcpy(new->header.uuid, (uint8_t *)uuid, sizeof(uuid));
	new->header.parent_vdi_id = iocb->base_vid;
	new->header.vdi_epoch = sys_epoch();
	if (data_vdi_id)
		sd_inode_copy_vdis(sheep_bnode_writer, sheep_bnode_reader,
				   data_vdi_id, iocb->store_policy,
				   iocb->nr_copies, iocb->copy_policy, new);
	else if (sd_store_policy_is_hyper(&new->header))
		sd_inode_init(new->data_vdi_id, 1);

	if (gref) {
		sd_assert(data_vdi_id);

		for (int i = 0; i < SD_INODE_DATA_INDEX; i++) {
			if (!data_vdi_id[i])
				continue;

			new->gref[i].generation = gref[i].generation + 1;
		}
	}

	return new;
}

/*
 * Create the inode object of VDI 'vid' from 'inode'.  Most of an inode is
 * data_vdi_id[] and gref[], which are zero but for the data objects it has,
 * and a new object reads as zeros where it isn't written: so only send the
 * inode up to its last 4 KiB block which isn't zero to the replicas,
 * rather than all of its 12 MB.  The stores fill in the rest with zeros,
 * also of an object which exists already (see default_write_existing()).
 */
static int create_inode_object(uint32_t vid, struct sd_inode *inode)
{
	const uint64_t *p = (const uint64_t *)inode;
	size_t n = sizeof(*inode) / sizeof(*p), len;

	while (n > 0 && !p[n - 1])
		n--;
	len = round_up(n * sizeof(*p), 4096);
	len = MAX(len, SD_INODE_HEADER_SIZE);
	len = MIN(len, sizeof(*inode));

	return sd_write_object(vid_to_vdi_oid(vid), (char *)inode, len, 0,
			       true);
}

/* Create a fresh vdi */
static int create_vdi(const struct vdi_iocb *iocb, uint32_t new_snapid,
		      uint32_t new_vid)
{
	struct sd_inode *new = alloc_inode(iocb, new_snapid, new_vid, NULL,
					   NULL);
	int ret;

	sd_debug("%s: size %" PRIu64 ", new_vid %" PRIx32 ", copies %d, "
		 "snapid %" PRIu32 " copy policy %"PRIu8 " store policy %"PRIu8
		 " block_size_shift %"PRIu8, iocb->name, iocb->size, new_vid,
		  iocb->nr_copies, new_snapid, new->header.copy_policy,
		  new->header.store_policy, iocb->block_size_shift);

	ret = create_inode_object(new_vid, new);
	if (ret != SD_RES_SUCCESS)
		ret = SD_RES_VDI_WRITE;

	free(new);
	return ret;
}

/*
 * Create a clone vdi from the existing snapshot
 *
 * This creates a working vdi 'new' based on the snapshot 'base'.  For example:
 *
 * [before]
 *                base
 *            o----o----o----x
 *
 * [after]
 *                base
 *            o----o----o----x
 *                  \
 *                   x new
 * x: working vdi
 * o: snapshot vdi
 */
static int clone_vdi(const struct vdi_iocb *iocb, uint32_t new_snapid,
		     uint32_t new_vid, uint32_t base_vid)
{
	struct sd_inode *new = NULL, *base = xzalloc(sizeof(*base));
	int ret;

	sd_debug("%s: size %" PRIu64 ", vid %" PRIx32 ", base %" PRIx32 ", "
		 "copies %d, block_size_shift %" PRIu8 ", snapid %" PRIu32,
		 iocb->name, iocb->size, new_vid, base_vid,
		 iocb->nr_copies, iocb->block_size_shift, new_snapid);

	ret = sd_read_object(vid_to_vdi_oid(base_vid), (char *)base,
			     sizeof(*base), 0);
	if (ret != SD_RES_SUCCESS) {
		ret = SD_RES_BASE_VDI_READ;
		goto out;
	}

	/* TODO: multiple sd_write_object should be performed atomically */

	for (int i = 0; i < ARRAY_SIZE(base->gref); i++) {
		if (base->data_vdi_id[i])
			base->gref[i].count++;
	}

	ret = sd_write_object(vid_to_vdi_oid(base_vid), (char *)base->gref,
			      sizeof(base->gref),
			      offsetof(struct sd_inode, gref), false);
	if (ret != SD_RES_SUCCESS) {
		ret = SD_RES_BASE_VDI_WRITE;
		goto out;
	}

	/* create a new vdi */
	new = alloc_inode(iocb, new_snapid, new_vid, base->data_vdi_id,
			  base->gref);
	/*
	 * The flags describe the kind of VDI, and the LBA size the format
	 * of its data, so they follow the base
	 */
	new->header.vdi_flags = base->header.vdi_flags;
	new->header.nvme_lba_shift = base->header.nvme_lba_shift;
	ret = create_inode_object(new_vid, new);
	if (ret != SD_RES_SUCCESS)
		ret = SD_RES_VDI_WRITE;

out:
	free(new);
	free(base);
	return ret;
}

/*
 * Create a snapshot vdi
 *
 * This makes the current working vdi 'base' a snapshot, and create a working
 * vdi 'new'.  For example:
 *
 * [before]
 *            o----o----o----x base
 *
 * [after]
 *                          base
 *            o----o----o----o----x new
 *
 * x: working vdi
 * o: snapshot vdi
 */
/*
 * A snapshot or rollback replaces the working VDI 'vid' by a new one, which
 * takes over its UUID: the UUID identifies the VDI, eg to the hosts of the
 * NVMe namespace an ACL serves it as, which keeps serving the new working
 * VDI.  Copy it to 'uuid' and give 'vid', which becomes a snapshot, a new
 * one.
 */
static int hand_over_uuid(uint32_t vid, uint8_t *uuid)
{
	size_t off = offsetof(struct sd_inode_header, uuid);
	size_t len = sizeof(((struct sd_inode_header *)NULL)->uuid);
	uuid_t fresh;
	int ret;

	ret = sd_read_object(vid_to_vdi_oid(vid), (char *)uuid, len, off);
	if (ret != SD_RES_SUCCESS)
		return SD_RES_VDI_READ;
	uuid_generate(fresh);
	ret = sd_write_object(vid_to_vdi_oid(vid), (char *)fresh, len, off,
			      false);
	return ret == SD_RES_SUCCESS ? ret : SD_RES_VDI_WRITE;
}

/*
 * The record of the NVMe reservation of the namespace goes to its new working
 * VDI 'new', from the inode header 'hdr' of the old one, see sheep/resv.c
 */
static void copy_resv_record(struct sd_inode *new, const void *hdr)
{
	const struct vdi_resv_record *rec =
		(const void *)((const char *)hdr + SD_RESV_RECORD_OFFSET);

	if (new->header.vdi_flags & (SD_VDI_FLAG_ACL | SD_VDI_FLAG_MEMBER) ||
	    rec->magic != SD_RESV_RECORD_MAGIC)
		return;
	memcpy((char *)&new->header + SD_RESV_RECORD_OFFSET, rec,
	       sizeof(*rec));
}

static int snapshot_vdi(const struct vdi_iocb *iocb, uint32_t new_snapid,
			uint32_t new_vid, uint32_t base_vid)
{
	struct sd_inode *new = NULL, *base = xzalloc(sizeof(*base));
	uint8_t uuid[sizeof(base->header.uuid)];
	int ret;

	sd_debug("%s: size %" PRIu64 ", vid %" PRIx32 ", base %" PRIx32 ", "
		 "copies %d, block_size_shift %"PRIu8 ", snapid %" PRIu32,
		 iocb->name, iocb->size, new_vid, base_vid,
		 iocb->nr_copies, iocb->block_size_shift, new_snapid);

	ret = sd_read_object(vid_to_vdi_oid(base_vid), (char *)base,
			     sizeof(*base), 0);
	if (ret != SD_RES_SUCCESS) {
		ret = SD_RES_BASE_VDI_READ;
		goto out;
	}

	/* TODO: multiple sd_write_object should be performed atomically */

	/*
	 * The UUID identifies the VDI, eg as the namespace an ACL serves it
	 * as, so it goes to the new working VDI, see hand_over_uuid().
	 */
	memcpy(uuid, base->header.uuid, sizeof(uuid));
	uuid_generate(base->header.uuid);

	/* update a base vdi */
	base->header.snap_ctime = iocb->time;

	for (int i = 0; i < ARRAY_SIZE(base->gref); i++) {
		if (base->data_vdi_id[i])
			base->gref[i].count++;
	}

	ret = sd_write_object(vid_to_vdi_oid(base_vid), (char *)base,
			      sizeof(*base), 0, false);
	if (ret != SD_RES_SUCCESS) {
		sd_err("updating gref of VDI %" PRIx32 "failed", base_vid);
		ret = SD_RES_BASE_VDI_WRITE;
		goto out;
	}

	/* create a new vdi */
	new = alloc_inode(iocb, new_snapid, new_vid, base->data_vdi_id,
			  base->gref);
	/*
	 * The flags describe the kind of VDI, and the LBA size the format
	 * of its data, so they follow the base
	 */
	new->header.vdi_flags = base->header.vdi_flags;
	new->header.nvme_lba_shift = base->header.nvme_lba_shift;
	memcpy(new->header.uuid, uuid, sizeof(uuid));
	copy_resv_record(new, &base->header);
	ret = create_inode_object(new_vid, new);
	if (ret != SD_RES_SUCCESS)
		ret = SD_RES_VDI_WRITE;

out:
	free(new);
	free(base);
	return ret;
}

/*
 * Rebase onto another snapshot vdi
 *
 * This makes the current working vdi 'base' a snapshot, and create a new
 * working vdi 'new' based on the snapshot 'base'.  We use this operation when
 * rollbacking to the snapshot or writing data to the snapshot.  Here is an
 * example:
 *
 * [before]
 *                base
 *            o----o----o----x cur
 *
 * [after]
 *                base
 *            o----o----o----o cur
 *                  \
 *                   x new
 * x: working vdi
 * o: snapshot vdi
 */
static int rebase_vdi(const struct vdi_iocb *iocb, uint32_t new_snapid,
		      uint32_t new_vid, uint32_t base_vid, uint32_t cur_vid)
{
	struct sd_inode *new = NULL, *base = xzalloc(sizeof(*base));
	struct sd_inode_header *cur = NULL;
	uint8_t uuid[sizeof(base->header.uuid)];
	int ret;

	sd_debug("%s: size %" PRIu64 ", vid %" PRIx32 ", base %" PRIx32 ", "
		 "cur %" PRIx32 ", copies %d, block_size_shift %"PRIu8
		 ", snapid %" PRIu32, iocb->name, iocb->size, new_vid,
		 base_vid, cur_vid, iocb->nr_copies, iocb->block_size_shift,
		 new_snapid);

	ret = sd_read_object(vid_to_vdi_oid(base_vid), (char *)base,
			     sizeof(*base), 0);
	if (ret != SD_RES_SUCCESS) {
		ret = SD_RES_BASE_VDI_READ;
		goto out;
	}

	/* TODO: multiple sd_write_object should be performed atomically */

	/* the UUID of the working VDI goes to the new one, as on a snapshot */
	ret = hand_over_uuid(cur_vid, uuid);
	if (ret != SD_RES_SUCCESS)
		goto out;

	/* and so does the reservation, not the one of the snapshot */
	cur = xzalloc(SD_INODE_HEADER_SIZE);
	ret = sd_read_object(vid_to_vdi_oid(cur_vid), (char *)cur,
			     SD_INODE_HEADER_SIZE, 0);
	if (ret != SD_RES_SUCCESS) {
		ret = SD_RES_VDI_READ;
		goto out;
	}

       ret = sd_write_object(vid_to_vdi_oid(cur_vid), (char *)&iocb->time,
                             sizeof(iocb->time),
                             offsetof(struct sd_inode_header, snap_ctime),
			     false);
	if (ret != SD_RES_SUCCESS) {
		ret = SD_RES_VDI_WRITE;
		goto out;
	}

	for (int i = 0; i < ARRAY_SIZE(base->gref); i++) {
		if (base->data_vdi_id[i])
			base->gref[i].count++;
	}
	/* update current working vdi */
	ret = sd_write_object(vid_to_vdi_oid(base_vid), (char *)base->gref,
			      sizeof(base->gref),
			      offsetof(struct sd_inode, gref), false);
	if (ret != SD_RES_SUCCESS) {
		ret = SD_RES_VDI_WRITE;
		goto out;
	}

	/* create a new vdi */
	new = alloc_inode(iocb, new_snapid, new_vid, base->data_vdi_id,
			  base->gref);
	/*
	 * The flags describe the kind of VDI, and the LBA size the format
	 * of its data, so they follow the base
	 */
	new->header.vdi_flags = base->header.vdi_flags;
	new->header.nvme_lba_shift = base->header.nvme_lba_shift;
	memcpy(new->header.uuid, uuid, sizeof(uuid));
	copy_resv_record(new, cur);
	ret = create_inode_object(new_vid, new);
	if (ret != SD_RES_SUCCESS)
		ret = SD_RES_VDI_WRITE;

out:
	free(cur);
	free(new);
	free(base);
	return ret;
}

/*
 * Return SUCCESS (range of bits set):
 * Iff we get a bitmap range [left, right) that VDI might be set between. if
 * right < left, this means a wrap around case where we should examine the
 * two split ranges, [left, SD_NR_VDIS - 1] and [0, right). 'Right' is the free
 * bit that might be used by newly created VDI.
 *
 * Otherwise:
 * Return NO_VDI (bit not set) or FULL_VDI (bitmap fully set)
 */
static int get_vdi_bitmap_range(const char *name, unsigned long *left,
				unsigned long *right)
{
	*left = sd_hash_vdi(name);

	if (unlikely(!*left))
		*left = 1;	/* 0x000000 should be skipeed */

	*right = find_next_zero_bit(sys->vdi_inuse, SD_NR_VDIS, *left);
	if (*left == *right)
		return SD_RES_NO_VDI;

	if (*right == SD_NR_VDIS) {
		/* Wrap around */
		*right = find_next_zero_bit(sys->vdi_inuse, SD_NR_VDIS, 1);
		if (*right == SD_NR_VDIS)
			return SD_RES_FULL_VDI;
	}
	return SD_RES_SUCCESS;
}

static inline bool vdi_has_tag(const struct vdi_iocb *iocb)
{
	if ((iocb->tag && iocb->tag[0]) || iocb->snapid)
		return true;
	return false;
}

static inline bool vdi_tag_match(const struct vdi_iocb *iocb,
				 const struct sd_inode_header *inode)
{
	const char *tag = iocb->tag;

	if (inode->tag[0] && !strncmp(inode->tag, tag, sizeof(inode->tag)))
		return true;
	if (iocb->snapid == inode->snap_id)
		return true;
	return false;
}

static int fill_vdi_info_range(uint32_t left, uint32_t right,
			       const struct vdi_iocb *iocb,
			       struct vdi_info *info)
{
	struct sd_inode_header inode;
	bool vdi_found = false, acl_denied = false;
	int ret = SD_RES_NO_VDI;
	uint32_t i;
	const char *name = iocb->name;

	for (i = right - 1; i >= left && i; i--) {
		if (!test_bit(i, sys->vdi_inuse) &&
		    !test_bit(i, sys->vdi_deleted))
			continue;

		ret = sd_read_object(vid_to_vdi_oid(i), (char *)&inode,
				     sizeof(inode), 0);
		if (ret != SD_RES_SUCCESS)
			goto out;

		if (!strncmp(inode.name, name, sizeof(inode.name))) {
			sd_debug("tag %s = %s, snap %u = %u", iocb->tag,
				 inode.tag, iocb->snapid, inode.snap_id);
			if (iocb->acl == LOCK_TYPE_SHARED) {
				/*
				 * Only VDIs with no ACLs can be shared.
				 */
				if (inode.acl_id) {
					sd_debug("VDI %" PRIx32 " belongs to "
						 "ACL %" PRIx32 " and cannot "
						 "be shared",
						 inode.vdi_id, inode.acl_id);
					acl_denied = true;
					continue;
				}
			} else if (iocb->acl != LOCK_TYPE_ANY) {
				/*
				 * VDIs are only visible to the ACL specified
				 * in the inode. LOCK_TYPE_ANY serves as a
				 * wildcard allowing access to all VDIs.
				 */
				if (inode.acl_id != iocb->acl) {
					sd_debug("VDI %" PRIx32 " belongs to "
						 "ACL %" PRIx32 ", not %"
						 PRIx32, inode.vdi_id,
						 inode.acl_id, iocb->acl);
					acl_denied = true;
					continue;
				}
			}
			if (vdi_has_tag(iocb)) {
				/* Read, delete, clone on snapshots */
				if (!vdi_is_snapshot(&inode)) {
					vdi_found = true;
					info->vid = inode.vdi_id;
					info->vdi_flags = inode.vdi_flags;
					continue;
				}
				if (!vdi_tag_match(iocb, &inode))
					continue;
			} else {
				/*
				 * Rollback & snap create, read, delete on
				 * current working VDI
				 */
				info->snapid = inode.snap_id + 1;
				if (vdi_is_snapshot(&inode)) {
					/* Current working VDI is deleted */
					info->vid = inode.vdi_id;
					info->vdi_flags = inode.vdi_flags;
					break;
				}
			}
			info->create_time = inode.create_time;
			info->vid = inode.vdi_id;
			info->vdi_flags = inode.vdi_flags;
			goto out;
		}
	}
	if (vdi_found)
		ret = SD_RES_NO_TAG;
	else
		ret = acl_denied ? SD_RES_VDI_DENIED : SD_RES_NO_VDI;
out:
	return ret;
}

/* Fill the VDI information from right to left in the bitmap */
static int fill_vdi_info(unsigned long left, unsigned long right,
			 const struct vdi_iocb *iocb, struct vdi_info *info)
{
	bool acl_denied;
	int ret;

	assert(left != right);
	/*
	 * If left == right, fill_vdi_info() shouldn't called by vdi_lookup().
	 * vdi_lookup() must return SD_RES_NO_VDI to its caller.
	 */

	if (left < right)
		return fill_vdi_info_range(left, right, iocb, info);

	if (likely(1 < right))
		ret = fill_vdi_info_range(1, right, iocb, info);
	else
		ret = SD_RES_NO_VDI;

	switch (ret) {
	case SD_RES_NO_VDI:
	case SD_RES_NO_TAG:
	case SD_RES_VDI_DENIED:
		acl_denied = (ret == SD_RES_VDI_DENIED);
		ret = fill_vdi_info_range(left, SD_NR_VDIS, iocb, info);
		if (acl_denied && ret == SD_RES_NO_VDI)
			ret = SD_RES_VDI_DENIED;
		break;
	default:
		break;
	}
	return ret;
}

/* Return SUCCESS if we find targeted VDI specified by iocb and fill info */
int vdi_lookup(const struct vdi_iocb *iocb, struct vdi_info *info)
{
	unsigned long left, right;
	int ret;

	if (!(sys->cinfo.flags & SD_CLUSTER_FLAG_RECYCLE_VID)) {
		ret = get_vdi_bitmap_range(iocb->name, &left, &right);
		info->free_bit = right;
		sd_debug("%s left %lx right %lx, %x", iocb->name, left, right,
			 ret);
		switch (ret) {
		case SD_RES_NO_VDI:
		case SD_RES_FULL_VDI:
			return ret;
		case SD_RES_SUCCESS:
			break;
		}
		return fill_vdi_info(left, right, iocb, info);
	} else {
		/*
		 * Why is the below heavy fill_vdi_info_range() required?
		 *
		 * Older sheepdog didn't have a functionality of recycling VID,
		 * so the above get_vdi_bitmap_range() can detect correct range
		 * of bitmap.
		 *
		 * But newer sheepdog (1.0 <=) recycles VID if a cluster is
		 * formatted with -R option. It can produce situations like
		 * below:
		 *
		 * The first state of VID bitmap:
		 * 0 0 1* 1* 1 0 0 0
		 * 1 is a VID bit of working VDI, 1* is a bit of snapshot.
		 * Assume the above 1 and 1* are used for VDI named "A" and
		 * its snapshots.
		 *
		 * Then, a user tries to create VDI "B". sd_hash_vdi() returns
		 * VID which conflicts with existing bits for A.
		 * 0 0 1* 1* 1 0 0 0
		 *        ^
		 *        |
		 *        sd_hash_vdi() returns VID which conflicts with the
		 *        above bit.
		 *
		 * So B acquires the left most free bit
		 * 0 0 1* 1* 1 1 0 0
		 *             ^
		 *             |
		 *             B acquires this bit.
		 *
		 * Then, the user deletes A and its snapshots. All of the family
		 * members are deleted. The bitmap becomes like below
		 * 0 0 0 0 0 1 0 0
		 *       ^
		 *       |
		 *       B's original VID sd_hash_vdi() calculates.
		 *
		 * Now sheep fails to lookup VID of B, because the VID
		 * calculated by sd_hash_vdi().
		 *
		 * The problem comes from that vdi bitmap is a hashtable with
		 * open addressing. Deleting a member from the table requires
		 * changeing places of the members. It is virtually impossible
		 * in a case of sheepdog (every inode object must be updated).
		 *
		 * This is the reason of the below fill_vdi_info(). Of course it
		 * is ugly and costly. But its cost is equal or less than
		 * "dog vdi list"'s one.
		 */

		info->free_bit = find_next_zero_bit(sys->vdi_inuse,
						    SD_NR_VDIS, 1);
		ret = fill_vdi_info_range(1, SD_NR_VDIS, iocb, info);
		if (ret == SD_RES_NO_VDI && info->vid != 0) {
			/*
			 * handle a case like below:
			 * 1. create A
			 * 2. create snapshots of A
			 * 3. delete A
			 * 4. create A again
			 *
			 * The inode object of A created in 1 shouldn't be
			 * overwritten because snapshots created in 2 depend
			 * on it.
			 */

			if (test_bit(info->vid, sys->vdi_inuse))
				return SD_RES_SUCCESS;
		}

		return ret;
	}
}

static int notify_vdi_add(uint32_t vdi_id, uint32_t nr_copies, uint32_t old_vid,
			  uint8_t copy_policy, uint8_t block_size_shift,
			  uint32_t acl)
{
	int ret;
	struct sd_req hdr;

	sd_init_req(&hdr, SD_OP_NOTIFY_VDI_ADD);
	hdr.vdi_state.old_vid = old_vid;
	hdr.vdi_state.new_vid = vdi_id;
	hdr.vdi_state.acl = acl;
	hdr.vdi_state.copies = nr_copies;
	hdr.vdi_state.set_bitmap = false;
	hdr.vdi_state.copy_policy = copy_policy;
	hdr.vdi_state.block_size_shift = block_size_shift;

	ret = exec_local_req(&hdr, NULL);
	if (ret != SD_RES_SUCCESS)
		sd_err("fail to notify vdi add event(%" PRIx32 ", %d, %" PRIx32
		       ", %"PRIu8 ")", vdi_id, nr_copies,
		       old_vid, block_size_shift);

	return ret;
}

/*
 * This function creates another working vdi with a new name.  The parent of the
 * newly created vdi is iocb->base_vid.
 *
 * There are 2 vdi create operation in SD:
 * 1. fresh create (base_vid == 0)
 * 2. clone create (base_vid != 0)
 *
 * This function expects NO_VDI returned from vdi_lookup().  Fresh create
 * started with id = 1 when there are no snapshot with the same name.  Working
 * VDI always has the highest snapid.
 */
int vdi_create(const struct vdi_iocb *iocb, uint32_t *new_vid)
{
	struct vdi_info info = {};
	int ret;

	ret = vdi_lookup(iocb, &info);
	switch (ret) {
	case SD_RES_SUCCESS:
		return SD_RES_VDI_EXIST;
	case SD_RES_NO_VDI:
		break;
	default:
		sd_err("%s", sd_strerror(ret));
		return ret;
	}

	if (info.snapid == 0)
		info.snapid = 1;
	*new_vid = info.free_bit;
	ret = notify_vdi_add(*new_vid, iocb->nr_copies,
			     iocb->base_vid == 0 ? info.vid : iocb->base_vid,
			     iocb->copy_policy, iocb->block_size_shift,
			     iocb->acl);
	if (ret != SD_RES_SUCCESS)
		return ret;

	if (iocb->base_vid == 0)
		return create_vdi(iocb, info.snapid, *new_vid);
	else
		return clone_vdi(iocb, info.snapid, *new_vid, iocb->base_vid);
}

/*
 * This function makes the current working vdi a snapshot, and create a new
 * working vdi with the same name.  The parent of the newly created vdi is
 * iocb->base_vid.
 *
 * There are 2 snapshot create operation in SD:
 * 1. snapshot create (base_vid == current_vid)
 * 2. rollback create (base_vid != current_vid)
 *
 * This function expects SUCCESS returned from vdi_lookup().  Both rollback and
 * snap create started with current working VDI's snap_id + 1. Working VDI
 * always has the highest snapid.
 */
/*
 * Create a snapshot, or roll back to one. Either replaces the working VDI,
 * whose id goes to *old_vid, by a new one, *new_vid.
 */
int vdi_snapshot(const struct vdi_iocb *iocb, uint32_t *new_vid,
		 uint32_t *old_vid)
{
	struct vdi_info info = {};
	int ret;

	ret = vdi_lookup(iocb, &info);
	if (ret != SD_RES_SUCCESS) {
		sd_err("%s", sd_strerror(ret));
		return ret;
	}

	sd_assert(info.snapid > 0);
	/*
	 * The new working VDI has to replace the old one in its ACL, which
	 * a half-done ACL change of it would get in the way of (see
	 * acl_replace_vdi())
	 */
	if (vdi_is_acl_busy(info.vid)) {
		sd_err("%s: an ACL change of VDI %"PRIx32" is in progress",
		       iocb->name, info.vid);
		return SD_RES_AGAIN;
	}
	*new_vid = info.free_bit;
	*old_vid = info.vid;
	ret = notify_vdi_add(*new_vid, iocb->nr_copies, info.vid,
			     iocb->copy_policy, iocb->block_size_shift,
			     iocb->acl);
	if (ret != SD_RES_SUCCESS)
		return ret;

	if (iocb->base_vid == info.vid)
		return snapshot_vdi(iocb, info.snapid, *new_vid,
				    iocb->base_vid);
	else
		return rebase_vdi(iocb, info.snapid, *new_vid, iocb->base_vid,
				  info.vid);
}

int read_vdis(char *data, int len, unsigned int *rsp_len)
{
	if (len != sizeof(sys->vdi_inuse))
		return SD_RES_INVALID_PARMS;

	memcpy(data, sys->vdi_inuse, sizeof(sys->vdi_inuse));
	*rsp_len = sizeof(sys->vdi_inuse);

	return SD_RES_SUCCESS;
}

int read_del_vdis(char *data, int len, unsigned int *rsp_len)
{
	if (len != sizeof(sys->vdi_deleted))
		return SD_RES_INVALID_PARMS;

	memcpy(data, sys->vdi_deleted, sizeof(sys->vdi_deleted));
	*rsp_len = sizeof(sys->vdi_deleted);

	return SD_RES_SUCCESS;
}

struct deletion_work {
	struct work work;
	uint32_t target_vid;
	int result;		/* SD_RES_* of the deletion */
	int finish_fd;		/* eventfd for notifying finish */
};

static int notify_vdi_deletion(uint32_t vdi_id)
{
	struct sd_req hdr;
	int ret;

	sd_init_req(&hdr, SD_OP_NOTIFY_VDI_DEL);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(vdi_id);

	ret = exec_local_req(&hdr, &vdi_id);
	if (ret != SD_RES_SUCCESS)
		sd_err("fail to notify vdi deletion(%" PRIx32 "), %d", vdi_id,
		       ret);

	return ret;
}

struct delete_arg {
	const struct sd_inode *inode;
	uint32_t *nr_deleted;
	int result;	/* of the first object which couldn't be removed */
};

static void delete_cb(struct sd_index *idx, void *arg, int ignore)
{
	struct delete_arg *darg = (struct delete_arg *)arg;
	uint64_t oid;
	int ret;

	if (idx->vdi_id) {
		oid = vid_to_data_oid(idx->vdi_id, idx->idx);
		if (idx->vdi_id != darg->inode->header.vdi_id)
			sd_debug("object %016" PRIx64 " is base's data, would"
				 " not be deleted.", oid);
		else {
			ret = sd_remove_object(oid);
			/* gone already if an earlier deletion failed */
			if (ret != SD_RES_SUCCESS && ret != SD_RES_NO_OBJ) {
				sd_err("remove object %016" PRIx64 " fail, %d",
				       oid, ret);
				if (darg->result == SD_RES_SUCCESS)
					darg->result = ret;
				return;
			}
			(*(darg->nr_deleted))++;
		}
	}
}

/*
 * The entries of data_vdi_id[] and gref[] a VDI of its size can use. The
 * NVMe target indexes them by SD_DATA_OBJ_SIZE rather than the object size
 * of the VDI, so cover both.
 */
static uint64_t inode_nr_entries(const struct sd_inode_header *hdr)
{
	uint64_t nr = MAX(count_data_objs(hdr),
			  DIV_ROUND_UP(hdr->vdi_size, SD_DATA_OBJ_SIZE));

	return MIN(nr, SD_INODE_DATA_INDEX);
}

/*
 * The bytes of data_vdi_id[] the inode uses. Needs the header and, for a
 * B-tree, its sd_index_header.
 */
static size_t inode_data_len(struct sd_inode *inode)
{
	/* The keys of a member VDI aren't bounded by its size */
	if (vdi_is_member(&inode->header))
		return sizeof(inode->data_vdi_id);
	/* The slots of an ACL, or the index of a B-tree */
	if (vdi_is_acl(&inode->header) ||
	    sd_store_policy_is_hyper(&inode->header))
		return sd_inode_get_meta_size(inode, SD_INODE_SIZE);
	return inode_nr_entries(&inode->header) *
		sizeof(inode->data_vdi_id[0]);
}

static void delete_vdi_work(struct work *work)
{
	struct deletion_work *dw =
		container_of(work, struct deletion_work, work);
	int ret = 0;
	uint32_t i, nr_deleted, nr_objs;
	struct sd_inode *inode = NULL;
	uint32_t vdi_id = dw->target_vid;
	uint64_t oid = vid_to_vdi_oid(vdi_id);
	size_t hlen = SD_INODE_HEADER_SIZE + sizeof(struct sd_index_header);
	size_t data_len;
	uint64_t nr_grefs;

	/*
	 * A struct sd_inode is 12MB, but only the part the VDI uses is read
	 * and zeroed: all of it would take that much memory and disk space
	 * on each node with a copy of the inode object.
	 */
	inode = malloc(sizeof(*inode));
	if (!inode) {
		sd_err("failed to allocate memory");
		dw->result = SD_RES_NO_MEM;
		return;
	}

	ret = sd_read_object(oid, (void *)inode, hlen, 0);
	if (ret != SD_RES_SUCCESS) {
		sd_err("cannot find VDI object %016"PRIx64": %s", oid,
		       sd_strerror(ret));
		ret = SD_RES_VDI_READ;
		goto out;
	}
	data_len = inode_data_len(inode);
	/* There are no data objects behind the keys of a member VDI */
	if (!vdi_is_member(&inode->header) &&
	    data_len > sizeof(struct sd_index_header)) {
		ret = sd_read_object(oid, (char *)inode + hlen,
				     data_len - sizeof(struct sd_index_header),
				     hlen);
		if (ret != SD_RES_SUCCESS) {
			sd_err("cannot read VDI object %016"PRIx64": %s", oid,
			       sd_strerror(ret));
			ret = SD_RES_VDI_READ;
			goto out;
		}
	}

	if (inode->header.vdi_size == 0 && vdi_is_deleted(inode))
		goto out;

	nr_deleted = 0;
	if (vdi_is_acl(&inode->header) || vdi_is_member(&inode->header)) {
		/*
		 * data_vdi_id[] of an ACL lists the VDIs it guards, and the
		 * one of a member VDI holds its keys; neither has data
		 * objects to delete.
		 */
	} else if (!sd_store_policy_is_hyper(&inode->header)) {
		nr_objs = count_data_objs(&inode->header);
		for (nr_deleted = 0, i = 0; i < nr_objs; i++) {
			uint32_t vid = sd_inode_get_vid(inode, i);

			if (vid) {
				sd_err("vid: %"PRIx32" still has objects", vid);
				ret = SD_RES_VDI_NOT_EMPTY;
				goto out;
			}
		}
	} else {
		/*
		 * todo: generational reference counting is not supported by
		 * hypervolume yet
		 */
		struct delete_arg arg = {inode, &nr_deleted, SD_RES_SUCCESS};

		/*
		 * Don't mark the VDI deleted if any of its objects is left,
		 * nothing would remove it after that; a retry can.
		 */
		ret = sd_inode_index_walk(inode, delete_cb, &arg);
		if (ret != SD_RES_SUCCESS) {
			sd_err("cannot read the index of VDI object %016"PRIx64
			       ": %s", oid, sd_strerror(ret));
			ret = SD_RES_VDI_READ;
			goto out;
		}
		if (arg.result != SD_RES_SUCCESS) {
			ret = arg.result;
			goto out;
		}
	}

	if (vdi_is_deleted(inode))
		goto out;

	/*
	 * Zero the generation references first and the header last, so
	 * that the VDI is only marked deleted once all of it is zeroed.
	 */
	nr_grefs = inode_nr_entries(&inode->header);
	if (nr_grefs) {
		size_t len = nr_grefs * sizeof(inode->gref[0]);
		char *zero = xzalloc(len);

		ret = sd_write_object(oid, zero, len,
				      offsetof(struct sd_inode, gref[0]),
				      false);
		free(zero);
		if (ret != SD_RES_SUCCESS) {
			sd_err("failed to zero the references of VDI object "
			       "%016"PRIx64": %s", oid, sd_strerror(ret));
			ret = SD_RES_VDI_WRITE;
			goto out;
		}
	}

	inode->header.vdi_size = 0;
	memset(inode->header.name, 0, sizeof(inode->header.name));
	memset(inode->data_vdi_id, 0, data_len);

	ret = sd_write_object(oid, (void *)inode,
			      SD_INODE_HEADER_SIZE + data_len, 0, false);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to mark VDI object %016"PRIx64" deleted: %s",
		       oid, sd_strerror(ret));
		ret = SD_RES_VDI_WRITE;
		goto out;
	}

	/*
	 * Not only when data objects were deleted here: the nodes drop
	 * what they cache of the inode object on the notification, too.
	 */
	notify_vdi_deletion(vdi_id);
	ret = SD_RES_SUCCESS;
out:
	free(inode);
	dw->result = ret;
}

static void delete_vdi_done(struct work *work)
{
	struct deletion_work *dw =
		container_of(work, struct deletion_work, work);

	if (dw->result != SD_RES_SUCCESS)
		sd_err("deleting vdi: %x failed: %s", dw->target_vid,
		       sd_strerror(dw->result));
	/* start_deletion() takes the result and frees dw */
	eventfd_xwrite(dw->finish_fd, 1);
}

static int start_deletion(struct request *req, uint32_t vid)
{
	struct deletion_work *dw = NULL;
	struct sd_rsp *rsp = &req->rp;
	int ret = SD_RES_SUCCESS, finish_fd;

	dw = xzalloc(sizeof(*dw));
	dw->target_vid = vid;
	finish_fd = dw->finish_fd = eventfd(0, 0);
	if (dw->finish_fd < 0) {
		sd_err("cannot create an eventfd for notifying finish of"
		       " deletion info: %m");
		ret = SD_RES_SYSTEM_ERROR;
		goto out;
	}

	dw->work.fn = delete_vdi_work;
	dw->work.done = delete_vdi_done;

	queue_work(sys->deletion_wqueue, &dw->work);

	/*
	 * the event fd is written by delete_vdi_done(), when all reference
	 * counters are decremented
	 */
	eventfd_xread(finish_fd);
	close(finish_fd);

	rsp->vdi.vdi_id = vid;
	ret = dw->result;
out:
	free(dw);

	return ret;
}

int vdi_delete(const struct vdi_iocb *iocb, struct request *req)
{
	struct vdi_info info;
	int ret;

	ret = vdi_lookup(iocb, &info);
	if (ret != SD_RES_SUCCESS)
		goto out;

	req->rp.vdi.vdi_flags = info.vdi_flags;
	ret = start_deletion(req, info.vid);
out:
	return ret;
}

void vdi_mark_deleted(uint32_t vid)
{
	struct vdi_state_entry *entry;

	sd_write_lock(&vdi_state_lock);
	entry = vdi_state_search(&vdi_state_root, vid);
	if (!entry) {
		sd_err("VID: %"PRIx32" not found", vid);
		goto out;
	}

	entry->deleted = true;
out:
	sd_rw_unlock(&vdi_state_lock);
}

/* Calculate a vdi attribute id from sheepdog_vdi_attr. */
static uint32_t hash_vdi_attr(const struct sheepdog_vdi_attr *attr)
{
	uint64_t hval;

	/* We cannot use sd_hash for backward compatibility. */
	hval = fnv_64a_buf(attr->name, sizeof(attr->name), FNV1A_64_INIT);
	hval = fnv_64a_buf(attr->tag, sizeof(attr->tag), hval);
	hval = fnv_64a_buf(&attr->snap_id, sizeof(attr->snap_id), hval);
	hval = fnv_64a_buf(attr->key, sizeof(attr->key), hval);

	return (uint32_t)(hval & ((UINT64_C(1) << VDI_SPACE_SHIFT) - 1));
}

int get_vdi_attr(struct sheepdog_vdi_attr *vattr, int data_len,
		 uint32_t vid, uint32_t *attrid, uint64_t create_time,
		 bool wr, bool excl, bool delete)
{
	struct sheepdog_vdi_attr tmp_attr;
	uint64_t oid;
	uint32_t end;
	int ret = SD_RES_NO_OBJ;

	vattr->ctime = create_time;

	*attrid = hash_vdi_attr(vattr);

	end = *attrid - 1;
	while (*attrid != end) {
		oid = vid_to_attr_oid(vid, *attrid);
		if (excl || !wr)
			ret = sd_read_object(oid, (char *)&tmp_attr,
					sizeof(tmp_attr), 0);

		if (ret == SD_RES_NO_OBJ && wr) {
			ret = sd_write_object(oid, (char *)vattr, data_len, 0,
					      true);
			if (ret)
				ret = SD_RES_EIO;
			else
				ret = SD_RES_SUCCESS;
			goto out;
		}

		if (ret != SD_RES_SUCCESS)
			goto out;

		/* compare attribute header */
		if (strcmp(tmp_attr.name, vattr->name) == 0 &&
		    strcmp(tmp_attr.tag, vattr->tag) == 0 &&
		    tmp_attr.snap_id == vattr->snap_id &&
		    strcmp(tmp_attr.key, vattr->key) == 0) {
			if (excl)
				ret = SD_RES_VDI_EXIST;
			else if (delete) {
				ret = sd_write_object(oid, (char *)"", 1,
				offsetof(struct sheepdog_vdi_attr, name),
						      false);
				if (ret)
					ret = SD_RES_EIO;
				else
					ret = SD_RES_SUCCESS;
			} else if (wr) {
				ret = sd_write_object(oid, (char *)vattr,
						      SD_ATTR_OBJ_SIZE, 0,
						      false);

				if (ret)
					ret = SD_RES_EIO;
				else
					ret = SD_RES_SUCCESS;
			} else
				ret = SD_RES_SUCCESS;
			goto out;
		}

		(*attrid)++;
	}

	sd_debug("there is no space for new VDIs");
	ret = SD_RES_FULL_VDI;
out:
	return ret;
}

static void clean_family(struct vdi_family_member *member)
{
	struct vdi_family_member *child;

	list_for_each_entry(child, &member->child_list_head, child_list_node) {
		clean_family(child);
	}

	if (list_linked(&member->child_list_node))
		list_del(&member->child_list_node);

	if (!list_linked(&member->roots_list))
		free(member);
}

void clean_vdi_state(void)
{
	struct vdi_family_member *member, *tmp;

	sd_write_lock(&vdi_state_lock);
	rb_destroy(&vdi_state_root, struct vdi_state_entry, node);
	INIT_RB_ROOT(&vdi_state_root);
	sd_rw_unlock(&vdi_state_lock);

	sd_mutex_lock(&vdi_family_mutex);

	list_for_each_entry_safe(member, tmp, &vdi_family_roots, roots_list) {
		clean_family(member);
		list_del(&member->roots_list);
		free(member);
	}

	sd_mutex_unlock(&vdi_family_mutex);
}

int sd_delete_vdi(const char *name)
{
	struct sd_req hdr;
	char data[SD_MAX_VDI_LEN] = {0};
	int ret;

	sd_init_req(&hdr, SD_OP_DEL_VDI);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = sizeof(data);
	pstrcpy(data, SD_MAX_VDI_LEN, name);

	ret = exec_local_req(&hdr, data);
	if (ret != SD_RES_SUCCESS)
		sd_err("Failed to delete vdi %s %s", name, sd_strerror(ret));

	return ret;
}

int sd_lookup_vdi(const char *name, uint32_t *vid)
{
	int ret;
	struct vdi_info info = {};
	struct vdi_iocb iocb = {
		.name = name,
		.data_len = strlen(name),
	};

	ret = vdi_lookup(&iocb, &info);
	switch (ret) {
	case SD_RES_SUCCESS:
		*vid = info.vid;
		break;
	case SD_RES_NO_VDI:
		break;
	default:
		sd_err("Failed to lookup name %s, %s", name, sd_strerror(ret));
	}

	return ret;
}

int sd_create_hyper_volume(const char *name, uint32_t *vdi_id)
{
	struct sd_req hdr;
	struct sd_rsp *rsp = (struct sd_rsp *)&hdr;
	char buf[SD_MAX_VDI_LEN] = {};
	int ret;

	pstrcpy(buf, SD_MAX_VDI_LEN, name);

	sd_init_req(&hdr, SD_OP_NEW_VDI);
	hdr.flags = SD_FLAG_CMD_WRITE;
	hdr.data_length = SD_MAX_VDI_LEN;

	hdr.vdi.vdi_size = SD_MAX_VDI_SIZE;
	hdr.vdi.copies = sys->cinfo.nr_copies;
	hdr.vdi.copy_policy = sys->cinfo.copy_policy;
	hdr.vdi.store_policy = SD_HYPER_STORE_POLICY;
	/* XXX Cannot use both features, Hypervolume and Change object size */
	if (sys->cinfo.block_size_shift != SD_DEFAULT_BLOCK_SIZE_SHIFT) {
		hdr.vdi.block_size_shift = SD_DEFAULT_BLOCK_SIZE_SHIFT;
		sd_warn("Cluster default object size is not"
			" SD_DATA_OBJ_SIZE(%d)."
			"Set VDI object size %d and create HyperVolume",
			SD_DEFAULT_BLOCK_SIZE_SHIFT,
			SD_DEFAULT_BLOCK_SIZE_SHIFT);
	}

	ret = exec_local_req(&hdr, buf);
	if (ret != SD_RES_SUCCESS) {
		sd_err("Failed to create VDI %s: %s", name, sd_strerror(ret));
		goto out;
	}

	if (vdi_id)
		*vdi_id = rsp->vdi.vdi_id;
out:
	return ret;
}

struct vdi_state_checkpoint {
	int epoch, nr_vs;
	struct vdi_state *vs;

	/* one reference per node which is going to collect this checkpoint */
	int refcnt;

	struct list_node list;
};

static LIST_HEAD(vdi_state_checkpoint_list);

main_fn void create_vdi_state_checkpoint(int epoch)
{
	/*
	 * take a checkpoint of current vdi state and associate it with
	 * the given epoch
	 */
	struct vdi_state_checkpoint *checkpoint;

	list_for_each_entry(checkpoint, &vdi_state_checkpoint_list, list) {
		if (checkpoint->epoch == epoch) {
			/*
			 * More than one node can join at the same epoch, and
			 * each of them frees this checkpoint once it collected
			 * its VDI state.  Keep it until the last one is done,
			 * otherwise the others find it gone and give up.
			 */
			checkpoint->refcnt++;
			sd_debug("checkpoint of epoch %d is shared by %d nodes",
				 epoch, checkpoint->refcnt);
			return;
		}

	}

	checkpoint = xzalloc(sizeof(*checkpoint));
	checkpoint->epoch = epoch;
	checkpoint->refcnt = 1;
	checkpoint->vs = fill_vdi_state_list_with_alloc(&checkpoint->nr_vs);
	INIT_LIST_NODE(&checkpoint->list);
	list_add_tail(&checkpoint->list, &vdi_state_checkpoint_list);

	sd_debug("creating a checkpoint of vdi state at epoch %d succeed",
		 epoch);
	sd_debug("a number of vdi state: %d", checkpoint->nr_vs);
}

main_fn int get_vdi_state_checkpoint(int epoch, uint32_t vid, void *data)
{
	struct vdi_state_checkpoint *checkpoint;
	struct vdi_state *vs;

	list_for_each_entry(checkpoint, &vdi_state_checkpoint_list, list) {
		if (checkpoint->epoch == epoch) {
			for (int i = 0; i < checkpoint->nr_vs; i++) {
				if (checkpoint->vs[i].vid == vid) {
					vs = &checkpoint->vs[i];
					goto found;
				}
			}

			sd_info("this node doesn't have a required entry of VID:"
				" %"PRIx32" at epoch %d", vid, epoch);
			return SD_RES_NO_CHECKPOINT_ENTRY;
		}
	}

	sd_info("get request for not prepared vdi state checkpoint, epoch: %d",
		epoch);
	return SD_RES_AGAIN;

found:
	memcpy(data, vs, sizeof(*vs));
	return SD_RES_SUCCESS;
}

main_fn void free_vdi_state_checkpoint(int epoch)
{
	struct vdi_state_checkpoint *checkpoint;

	list_for_each_entry(checkpoint, &vdi_state_checkpoint_list, list) {
		if (checkpoint->epoch == epoch) {
			if (--checkpoint->refcnt > 0) {
				sd_debug("checkpoint of epoch %d is still needed"
					 " by %d nodes", epoch,
					 checkpoint->refcnt);
				return;
			}

			list_del(&checkpoint->list);
			free(checkpoint->vs);
			free(checkpoint);

			return;
		}
	}

	/*
	 * A node only takes a checkpoint when it sees somebody else join, so a
	 * node which joined together with the requester never had one.  Losing
	 * a checkpoint we do not have is nothing to die for.
	 */
	sd_info("no vdi state checkpoint of epoch %d to free", epoch);
}

static int clean_matched_obj(uint64_t oid, const char *path,
			     uint32_t epoch, uint8_t ec_index,
			     struct vnode_info *vinfo, void *arg)
{
	uint32_t vid = oid_to_vid(*(uint64_t *)arg);
	int ret = SD_RES_SUCCESS;

	if (oid_to_vid(oid) == vid) {
		sd_info("removing object %016"PRIx64" (path: %s), it means the"
			" object is leaked", oid, path);
		ret = unlink(path);
		if (ret) {
			sd_err("failed to unlink %s", path);
			ret = SD_RES_EIO;
		}
	}

	return ret;
}

static main_fn void do_vid_gc(struct vdi_family_member *member)
{
	struct vdi_state_entry *entry = member->entry;
	uint32_t vid = entry->vid;
	uint64_t oid = vid_to_vdi_oid(vid);
	struct vdi_family_member *child;

	rb_erase(&entry->node, &vdi_state_root);
	free(entry);

	list_for_each_entry(child, &member->child_list_head, child_list_node) {
		do_vid_gc(child);
	}

	if (list_linked(&member->roots_list))
		list_del(&member->roots_list);

	free(member);

	if (sd_store && sd_store->exist(oid, -1)) {
		sd_store->remove_object(oid, -1);
		for_each_object_in_wd(clean_matched_obj, false, &oid);
	}

	atomic_clear_bit(vid, sys->vdi_inuse);
	atomic_clear_bit(vid, sys->vdi_deleted);
}

main_fn void run_vid_gc(uint32_t vid)
{
	struct vdi_state_entry *entry;
	struct vdi_family_member *member, *root;

	sd_write_lock(&vdi_state_lock);
	sd_mutex_lock(&vdi_family_mutex);
	entry = vdi_state_search(&vdi_state_root, vid);
	if (!entry) {
		sd_alert("vid %"PRIx32" doesn't have its entry", vid);
		goto out;
	}

	member = entry->family_member;
	root = lookup_root(member);

	if (is_all_members_deleted(root)) {
		sd_info("all members of the family (root: %"PRIx32
			") are deleted", root->vid);
		do_vid_gc(root);
	} else
		sd_info("not all members of the family (root: %"PRIx32
			") are deleted", root->vid);

out:
	sd_mutex_unlock(&vdi_family_mutex);
	sd_rw_unlock(&vdi_state_lock);

}
