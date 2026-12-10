/*
 * Copyright (C) 2026 SUSE LLC
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

/*
 * Adding a VDI to an ACL and removing it ('dog acl add/remove vdi').
 *
 * The slot of a VDI in data_vdi_id[] of the ACL inode is the NSID of its
 * namespace minus one, and the ACL id in the inode of the VDI (and of its
 * snapshots) names the ACL it belongs to.  The NVMe target of every sheep
 * serves the VDIs in the slots as namespaces, holding a shared lock on
 * each, and registers a namespace once the ACL id of its VDI is set, so:
 *
 * - add writes the slot, then max_data_id_nr and vdi_epoch of the ACL,
 *   then sets the ACL id of the VDI.
 *
 * - remove does the reverse: it clears the slot, which makes the targets
 *   unregister the namespace and drop their locks, waits for the VDI to be
 *   unlocked, and clears the ACL id, which sheep refuses for a locked VDI.
 *   If the VDI stays locked, e.g. by 'dog vdi lock', it puts the VDI back
 *   into its slot, which makes the targets register it again.
 *
 * The gateway which received the request makes all the steps, so a client
 * going away can't leave a change half done.  Two changes of the same VDI
 * must not interleave and see each other's half-done change, so the
 * gateway marks the VDI busy first (SD_OP_VDI_ACL_BUSY), waiting while
 * another change of it is in progress.  A gateway which left the cluster
 * can leave a half-done change behind, which the next change completes.
 */

#include <sys/random.h>

#include "sheep_priv.h"

/* How long remove waits for the targets to unlock the VDI, in seconds */
#define ACL_UNREGISTER_TIMEOUT 30

/*
 * How long a change waits for another change of the VDI to finish, in
 * seconds: longer than a remove can wait for the VDI to be unlocked
 */
#define ACL_BUSY_TIMEOUT (2 * ACL_UNREGISTER_TIMEOUT)

static int send_acl_busy(uint32_t vid, uint64_t cookie, bool set)
{
	struct sd_req hdr;

	sd_init_req(&hdr, SD_OP_VDI_ACL_BUSY);
	hdr.acl_busy.vid = vid;
	hdr.acl_busy.set = set;
	hdr.acl_busy.cookie = cookie;
	return exec_local_req(&hdr, NULL);
}

/* Mark the VDI busy, see vdi_set_acl_busy() */
static int acl_vdi_busy(uint32_t vid, uint64_t cookie)
{
	struct timespec delay = { 0, 10 * 1000 * 1000 };
	time_t deadline = time(NULL) + ACL_BUSY_TIMEOUT;
	int ret;

	while ((ret = send_acl_busy(vid, cookie, true)) == SD_RES_AGAIN &&
	       time(NULL) < deadline) {
		nanosleep(&delay, NULL);
		/* back off up to 100ms */
		if (delay.tv_nsec < 100 * 1000 * 1000)
			delay.tv_nsec *= 2;
	}
	if (ret == SD_RES_AGAIN)
		sd_err("another ACL change of VDI %"PRIx32" is still in "
		       "progress", vid);
	else if (ret != SD_RES_SUCCESS)
		sd_err("failed to start the ACL change of VDI %"PRIx32": %s",
		       vid, sd_strerror(ret));
	return ret;
}

static void acl_vdi_idle(uint32_t vid, uint64_t cookie)
{
	int ret = send_acl_busy(vid, cookie, false);

	/* the other nodes drop it once this node leaves */
	if (ret != SD_RES_SUCCESS)
		sd_err("failed to end the ACL change of VDI %"PRIx32": %s",
		       vid, sd_strerror(ret));
}

static int read_vdi_header(uint32_t vid, struct sd_inode_header *hdr)
{
	int ret = sd_read_object(vid_to_vdi_oid(vid), (char *)hdr,
				 sizeof(*hdr), 0);

	if (ret != SD_RES_SUCCESS)
		sd_err("failed to read inode of VDI %"PRIx32": %s", vid,
		       sd_strerror(ret));
	return ret;
}

/* The VDI table of an ACL, up to the slot of the highest NSID needed */
struct acl_table {
	uint32_t acl;
	struct sd_inode_header hdr;
	uint32_t nr_slots;
	uint32_t *slots;
};

static int read_acl_table(uint32_t acl, uint32_t nsid, struct acl_table *t)
{
	int ret;

	t->acl = acl;
	ret = read_vdi_header(acl, &t->hdr);
	if (ret != SD_RES_SUCCESS)
		return ret;
	if (!vdi_is_acl(&t->hdr)) {
		sd_err("VDI %"PRIx32" is not an ACL", acl);
		return SD_RES_INVALID_PARMS;
	}
	/* one slot more for an add without NSID to append the VDI */
	t->nr_slots = MIN(MAX(t->hdr.max_data_id_nr + 1, nsid), SD_MAX_NSID);
	t->slots = xcalloc(t->nr_slots, sizeof(*t->slots));
	ret = sd_read_object(vid_to_vdi_oid(acl), (char *)t->slots,
			     t->nr_slots * sizeof(*t->slots),
			     data_vid_offset(0));
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to read VDIs of ACL %"PRIx32": %s", acl,
		       sd_strerror(ret));
		free(t->slots);
		t->slots = NULL;
	}
	return ret;
}

/* The slots beyond max_data_id_nr are ignored */
static uint32_t acl_slot(const struct acl_table *t, uint32_t idx)
{
	return idx < t->hdr.max_data_id_nr && idx < t->nr_slots ?
		t->slots[idx] : 0;
}

/*
 * A slot is only in use if its VDI belongs to the ACL: an add which didn't
 * get to set the ACL id of the VDI leaves a stale slot behind
 */
static bool acl_slot_in_use(const struct acl_table *t, uint32_t idx)
{
	struct sd_inode_header hdr;
	uint32_t vid = acl_slot(t, idx);

	if (!vid)
		return false;
	return sd_read_object(vid_to_vdi_oid(vid), (char *)&hdr,
			      sizeof(hdr), 0) == SD_RES_SUCCESS &&
		hdr.name[0] && hdr.acl_id == t->acl;
}

static int acl_find_slot(const struct acl_table *t, uint32_t vid)
{
	for (uint32_t i = 0; i < t->hdr.max_data_id_nr && i < t->nr_slots; i++)
		if (t->slots[i] == vid)
			return i;
	return -1;
}

static int acl_write_slot(struct acl_table *t, uint32_t idx, uint32_t vid)
{
	/* the slots are no data object VIDs, see SD_FLAG_CMD_NO_REFCNT */
	int ret = sd_write_object_fwd(vid_to_vdi_oid(t->acl), (char *)&vid,
				      sizeof(vid), data_vid_offset(idx),
				      false, SD_FLAG_CMD_NO_REFCNT);

	if (ret != SD_RES_SUCCESS)
		sd_err("failed to write slot %"PRIu32" of ACL %"PRIx32": %s",
		       idx, t->acl, sd_strerror(ret));
	else if (idx < t->nr_slots)
		t->slots[idx] = vid;
	return ret;
}

/*
 * Write max_data_id_nr and bump vdi_epoch of the ACL.  The write of
 * vdi_epoch tells the targets to look at the VDI table again (see
 * is_vdi_epoch_update()), so it has to follow the slot writes.
 */
static int acl_write_nr(struct acl_table *t, uint32_t nr)
{
	size_t start = offsetof(struct sd_inode_header, max_data_id_nr);
	size_t end = offsetof(struct sd_inode_header, vdi_epoch) +
		sizeof(t->hdr.vdi_epoch);
	uint32_t old_nr = t->hdr.max_data_id_nr;
	int ret;

	t->hdr.max_data_id_nr = nr;
	t->hdr.vdi_epoch++;
	ret = sd_write_object(vid_to_vdi_oid(t->acl),
			      (char *)&t->hdr + start, end - start, start,
			      false);
	if (ret != SD_RES_SUCCESS) {
		sd_err("failed to update the header of ACL %"PRIx32": %s",
		       t->acl, sd_strerror(ret));
		t->hdr.max_data_id_nr = old_nr;
	}
	return ret;
}

struct vdi_family {
	const char *name;
	uint32_t acl;
	uint32_t *vids;
	int nr_vids;
};

static int collect_vdi_family_range(uint32_t left, uint32_t right,
				    struct vdi_family *f)
{
	struct sd_inode_header hdr;
	int ret;

	for (uint32_t vid = left; vid < right; vid++) {
		if (!test_bit(vid, sys->vdi_inuse) ||
		    test_bit(vid, sys->vdi_deleted))
			continue;
		ret = read_vdi_header(vid, &hdr);
		if (ret != SD_RES_SUCCESS)
			return ret;
		if (strncmp(hdr.name, f->name, sizeof(hdr.name)) ||
		    hdr.acl_id != f->acl)
			continue;
		f->vids = xrealloc(f->vids, (f->nr_vids + 1) *
				   sizeof(*f->vids));
		f->vids[f->nr_vids++] = vid;
	}
	return SD_RES_SUCCESS;
}

/*
 * Collect the VDIs sharing the name and the ACL of the VDI: a VDI is looked
 * up by name, so the working VDI and its snapshots have to move to another
 * ACL together to stay reachable.  VDIs of a name are allocated from the
 * hash of the name upwards, see vdi_lookup().
 */
static int collect_vdi_family(const char *name, uint32_t acl,
			      struct vdi_family *f)
{
	unsigned long left = sd_hash_vdi(name), right;
	int ret;

	f->name = name;
	f->acl = acl;
	if (!left)
		left = 1;
	right = find_next_zero_bit(sys->vdi_inuse, SD_NR_VDIS, left);
	if (right < SD_NR_VDIS)
		return collect_vdi_family_range(left, right, f);
	/* wrap around */
	ret = collect_vdi_family_range(left, SD_NR_VDIS, f);
	if (ret == SD_RES_SUCCESS)
		ret = collect_vdi_family_range(1, find_next_zero_bit(
				sys->vdi_inuse, SD_NR_VDIS, 1), f);
	return ret;
}

static int alter_one_acl(uint32_t vid, uint32_t old_acl, uint32_t new_acl)
{
	struct sd_req hdr;

	sd_init_req(&hdr, SD_OP_ALTER_VDI_ACL);
	hdr.vdi_state.old_vid = vid;
	hdr.vdi_state.old_acl = old_acl;
	hdr.vdi_state.acl = new_acl;
	return exec_local_req(&hdr, NULL);
}

/* Move the VDI and its snapshots from ACL old_acl to new_acl */
static int alter_vdi_family_acl(const char *name, uint32_t old_acl,
				uint32_t new_acl)
{
	struct vdi_family f = {};
	int i, ret;

	ret = collect_vdi_family(name, old_acl, &f);
	if (ret != SD_RES_SUCCESS)
		goto out;
	if (!f.nr_vids) {
		sd_err("no VDI %s in ACL %"PRIx32" found", name, old_acl);
		ret = SD_RES_NO_VDI;
		goto out;
	}
	/* check all of them up front, rather than moving half of them back */
	for (i = 0; i < f.nr_vids; i++) {
		ret = vdi_can_alter_acl(f.vids[i], old_acl);
		if (ret != SD_RES_SUCCESS)
			goto out;
	}
	for (i = 0; i < f.nr_vids; i++) {
		ret = alter_one_acl(f.vids[i], old_acl, new_acl);
		if (ret == SD_RES_SUCCESS)
			continue;
		sd_err("failed to move VDI %"PRIx32" to ACL %"PRIx32": %s",
		       f.vids[i], new_acl, sd_strerror(ret));
		/* undo the ones already moved to keep the family whole */
		while (i-- > 0)
			if (alter_one_acl(f.vids[i], new_acl, old_acl) !=
			    SD_RES_SUCCESS)
				sd_err("VDI %"PRIx32" is left behind in ACL %"
				       PRIx32, f.vids[i], new_acl);
		break;
	}
out:
	free(f.vids);
	return ret;
}

static bool wait_vdi_unlocked(uint32_t vid, unsigned int timeout)
{
	time_t deadline = time(NULL) + timeout;

	while (vdi_is_locked(vid)) {
		if (time(NULL) >= deadline)
			return false;
		usleep(100 * 1000);
	}
	return true;
}

static int do_acl_add_vdi(uint32_t acl, uint32_t vid, uint32_t nsid,
			  const struct sd_inode_header *vdi)
{
	struct acl_table t = {};
	bool in_acl = vdi->acl_id == acl;
	uint32_t old_nr, idx;
	int stale, ret;

	ret = read_acl_table(acl, nsid, &t);
	if (ret != SD_RES_SUCCESS)
		return ret;
	old_nr = t.hdr.max_data_id_nr;

	/*
	 * If the VDI isn't in the ACL, a slot naming it is stale, left behind
	 * by an add which didn't get to set the ACL id of the VDI.  Reuse it,
	 * or clear it below, so that the VDI doesn't end up in two slots.
	 */
	stale = acl_find_slot(&t, vid);
	if (in_acl && stale >= 0) {
		ret = SD_RES_VDI_IN_ACL;
		goto out;
	}
	/*
	 * Else a remove which didn't get to clear the ACL id of the VDI left
	 * it in the ACL: just put it back into a slot, which makes the
	 * targets register its namespace again.
	 */
	if (in_acl)
		sd_info("VDI %"PRIx32" is in no slot of ACL %"PRIx32
			", adding it back", vid, acl);

	if (nsid) {
		idx = nsid - 1;
		if (acl_slot(&t, idx) != vid && acl_slot_in_use(&t, idx)) {
			sd_info("NSID %"PRIu32" of ACL %"PRIx32" is in use by "
				"VDI %"PRIx32, nsid, acl, acl_slot(&t, idx));
			ret = SD_RES_NSID_IN_USE;
			goto out;
		}
	} else if (stale >= 0) {
		idx = stale;
	} else {
		for (idx = 0; idx < t.nr_slots; idx++)
			if (!acl_slot_in_use(&t, idx))
				break;
		if (idx >= SD_MAX_NSID) {
			ret = SD_RES_ACL_FULL;
			goto out;
		}
	}

	/* The VDI table first */
	ret = acl_write_slot(&t, idx, vid);
	if (ret != SD_RES_SUCCESS)
		goto out;
	if (stale >= 0 && (uint32_t)stale != idx &&
	    acl_write_slot(&t, stale, 0) != SD_RES_SUCCESS)
		sd_err("failed to clear stale slot %d of ACL %"PRIx32,
		       stale, acl);

	/* Then the header, so the slot is within max_data_id_nr */
	ret = acl_write_nr(&t, MAX(old_nr, idx + 1));
	if (ret != SD_RES_SUCCESS) {
		/* beyond max_data_id_nr the slot is ignored */
		if (idx < old_nr)
			acl_write_slot(&t, idx, 0);
		goto out;
	}

	/* And finally the ACL id of the VDI */
	if (in_acl)
		goto out;
	ret = alter_vdi_family_acl(vdi->name, 0, acl);
	if (ret != SD_RES_SUCCESS) {
		if (acl_write_slot(&t, idx, 0) != SD_RES_SUCCESS ||
		    acl_write_nr(&t, old_nr) != SD_RES_SUCCESS)
			sd_err("failed to revert ACL %"PRIx32" changes for VDI "
			       "%"PRIx32, acl, vid);
	}
out:
	free(t.slots);
	return ret;
}

static int do_acl_remove_vdi(uint32_t acl, uint32_t vid, bool force,
			     const struct sd_inode_header *vdi)
{
	struct acl_table t = {};
	uint32_t old_nr, nr;
	int idx, ret;

	if (vdi->acl_id != acl)
		return SD_RES_VDI_NOT_IN_ACL;

	ret = read_acl_table(acl, 0, &t);
	if (ret != SD_RES_SUCCESS)
		return ret;
	old_nr = t.hdr.max_data_id_nr;

	idx = acl_find_slot(&t, vid);
	if (idx < 0) {
		/*
		 * A remove which didn't get to clear the ACL id of the VDI,
		 * finish it
		 */
		sd_info("VDI %"PRIx32" is in no slot of ACL %"PRIx32
			", clearing its ACL id", vid, acl);
	} else {
		/* Take the VDI out of the table, closing a hole at its end */
		ret = acl_write_slot(&t, idx, 0);
		if (ret != SD_RES_SUCCESS)
			goto out;
		nr = MIN(old_nr, t.nr_slots);
		if ((uint32_t)idx == nr - 1)
			while (nr > 0 && !t.slots[nr - 1])
				nr--;
		ret = acl_write_nr(&t, nr);
		if (ret != SD_RES_SUCCESS)
			goto restore;
		if (force)
			goto out;
	}

	if (!wait_vdi_unlocked(vid, ACL_UNREGISTER_TIMEOUT)) {
		sd_err("VDI %"PRIx32" is still locked, cannot remove it from "
		       "ACL %"PRIx32, vid, acl);
		ret = SD_RES_VDI_LOCKED;
		goto restore;
	}
	ret = alter_vdi_family_acl(vdi->name, acl, 0);
	if (ret == SD_RES_SUCCESS)
		goto out;
restore:
	if (idx >= 0 &&
	    (acl_write_slot(&t, idx, vid) != SD_RES_SUCCESS ||
	     acl_write_nr(&t, old_nr) != SD_RES_SUCCESS))
		sd_err("VDI %"PRIx32" is left out of the VDIs of ACL %"PRIx32,
		       vid, acl);
out:
	free(t.slots);
	return ret;
}

/* SD_OP_ACL_ADD_VDI and SD_OP_ACL_DEL_VDI, on the gateway */
int acl_change_vdi(const struct sd_req *req)
{
	uint32_t acl = req->acl_vdi.acl, vid = req->acl_vdi.vid;
	uint32_t nsid = req->acl_vdi.nsid;
	bool add = req->opcode == SD_OP_ACL_ADD_VDI;
	struct sd_inode_header vdi;
	uint64_t cookie;
	int ret;

	if (!acl || !vid || nsid > SD_MAX_NSID)
		return SD_RES_INVALID_PARMS;

	/* identifies this change to the other nodes */
	while (getrandom(&cookie, sizeof(cookie), 0) != sizeof(cookie))
		;
	ret = acl_vdi_busy(vid, cookie);
	if (ret != SD_RES_SUCCESS)
		return ret;

	/* Now that the VDI is ours, look at it */
	ret = read_vdi_header(vid, &vdi);
	if (ret != SD_RES_SUCCESS)
		goto out;
	if (!vdi.name[0] || vdi_is_acl(&vdi)) {
		ret = SD_RES_NO_VDI;
		goto out;
	}
	/* a VDI in another ACL is invisible to this one */
	if (vdi.acl_id && vdi.acl_id != acl) {
		ret = SD_RES_VDI_DENIED;
		goto out;
	}

	if (add)
		ret = do_acl_add_vdi(acl, vid, nsid, &vdi);
	else
		ret = do_acl_remove_vdi(acl, vid,
					req->acl_vdi.flags & SD_ACL_VDI_FORCE,
					&vdi);
out:
	acl_vdi_idle(vid, cookie);
	return ret;
}

/*
 * A snapshot or rollback replaced 'old_vid', the working VDI of a VDI in
 * ACL 'acl', by 'new_vid': put the new one into the slot of the old one,
 * so the targets serve it as the same namespace (see
 * sync_acl_namespaces()); the write of vdi_epoch makes them look.
 *
 * Called by cluster_new_vdi(): the cluster operation keeps any other one
 * from running meanwhile, so no ACL change of the VDI can start, and the
 * caller refuses to replace a VDI with one in progress.
 */
int acl_replace_vdi(uint32_t acl, uint32_t old_vid, uint32_t new_vid)
{
	struct acl_table t = {};
	int idx, ret;

	ret = read_acl_table(acl, 0, &t);
	if (ret != SD_RES_SUCCESS)
		return ret;
	idx = acl_find_slot(&t, old_vid);
	if (idx >= 0) {
		ret = acl_write_slot(&t, idx, new_vid);
		if (ret == SD_RES_SUCCESS)
			ret = acl_write_nr(&t, t.hdr.max_data_id_nr);
		if (ret == SD_RES_SUCCESS)
			sd_info("VDI %"PRIx32" replaces VDI %"PRIx32" as "
				"NSID %d of ACL %"PRIx32, new_vid, old_vid,
				idx + 1, acl);
	}
	free(t.slots);
	return ret;
}
