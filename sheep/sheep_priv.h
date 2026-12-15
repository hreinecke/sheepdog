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
#ifndef __SHEEP_PRIV_H__
#define __SHEEP_PRIV_H__

#include <inttypes.h>
#include <stdbool.h>
#include <urcu/uatomic.h>
#include <time.h>
#include <pthread.h>
#include <math.h>
#include <errno.h>
#include <poll.h>
#include <sys/statvfs.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <dirent.h>
#include <string.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/epoll.h>
#include <signal.h>
#include <uuid/uuid.h>

#include "sheepdog_proto.h"
#include "event.h"
#include "util.h"
#include "work.h"
#include "net.h"
#include "sheep.h"
#include "cluster.h"
#include "rbtree.h"
#include "strbuf.h"
#include "sha1.h"
#include "config.h"
#include "sockfd_cache.h"
#include "fec.h"
#include "common.h"

 /*
  * Functions that update global info must be called in the main
  * thread.  Add main_fn markers to such functions.
  *
  * Functions that can sleep (e.g. disk I/Os or network I/Os) must be
  * called in the worker threads.  Add worker_fn markers to such
  * functions.
  */
#ifdef HAVE_TRACE
#define MAIN_FN_SECTION ".sd_main"
#define WORKER_FN_SECTION ".sd_worker"

#define main_fn __attribute__((section(MAIN_FN_SECTION)))
#define worker_fn __attribute__((section(WORKER_FN_SECTION)))
#else
#define main_fn
#define worker_fn
#endif

enum client_info_type {
	CLIENT_INFO_TYPE_DEFAULT = 1,
#ifdef HAVE_RDMA
	CLIENT_INFO_TYPE_RDMA,
#endif
};

struct client_info {
	enum client_info_type type;

	struct connection conn;

	struct request *rx_req;
	struct work rx_work;
	/* holds the header across rx_work's asynchronous read steps */
	struct sd_req rx_hdr;

	struct request *tx_req;
	struct work tx_work;
	/* holds the response header across tx_work's asynchronous write */
	struct sd_rsp tx_rsp;

	unsigned int ci_num_reqs;
	unsigned int ci_max_reqs;

	struct list_head done_reqs;

	refcnt_t refcnt;

#ifdef HAVE_RDMA
	/* the accepted RDMA connection (QP/CQs/comp channel/recv pool) this
	 * client_info belongs to; owned by rdma_server.c */
	struct rdma_server_conn *rdma_conn;
#endif
};

enum REQUST_STATUS {
	REQUEST_INIT,
	REQUEST_QUEUED,
	REQUEST_DONE,
	REQUEST_DROPPED
};

enum store_id {
	PLAIN_STORE,
	TREE_STORE
};

struct request_iocb {
	uint32_t count;
	int efd;
	int result;
};

typedef void (*local_req_cb_t)(struct request *req);

struct request {
	struct sd_req rq;
	struct sd_rsp rp;
	/* rp before sd_op_template.process_fast, see queue_fast_request() */
	struct sd_rsp fast_rp;

	const struct sd_op_template *op;

	void *data;
	unsigned int data_length;

	struct client_info *ci;
	struct list_node request_list;
	struct list_node pending_list;
	struct timer retry_timer;

	refcnt_t refcnt;
	bool local;
	int local_req_efd;

	/*
	 * When set, put_request() calls local_done(req) instead of
	 * signalling local_req_efd, and frees req itself afterwards.
	 * Used by exec_local_req_cb() to submit a local request without
	 * blocking the calling thread until it completes.
	 *
	 * local_done may run on the main thread or, for gateway requests
	 * with a final result, directly on the gateway worker which
	 * processed the request (local_gateway_work()) -- so it must not
	 * touch main-thread-only state, and callbacks of different
	 * requests may run concurrently.
	 */
	local_req_cb_t local_done;
	void *local_done_arg;

	uint64_t local_oid;

	struct vnode_info *vinfo;

	struct work work;
	enum REQUST_STATUS status;
	bool stat; /* true if this request is during stat */
	unsigned int retry_count; /* consecutive retries without progress */

#ifdef HAVE_RDMA
	/*
	 * Set by rdma_server.c while handling the incoming request, consumed
	 * and freed by rdma_send_reply() when the response goes out. Kept on
	 * the request (not client_info) so pipelined requests on the same
	 * RDMA connection don't stomp on each other's addr/rkey.
	 */
	struct rdma_req_ctx *rdma_ctx;
#endif
};

/*
 * Well below vm.max_map_count, 65530 by default: every cached object is a
 * mapping, besides an fd.
 */
#define DEFAULT_MAX_STORE_CACHE 8192

struct sd_cache_stat {
	unsigned int nr_open;
	unsigned int nr_close;
	unsigned int nr_cache_entries;
	unsigned int nr_cache_hits;
};

struct system_info {
	struct cluster_driver *cdrv;
	const char *cdrv_option;

	struct sd_node this_node;

	struct cluster_info cinfo;
	enum sd_node_status node_status;

	uint64_t disk_space;

	DECLARE_BITMAP(vdi_inuse, SD_NR_VDIS);
	DECLARE_BITMAP(vdi_deleted, SD_NR_VDIS);

	int local_req_efd;

	struct sd_mutex local_req_lock;
	struct list_head local_req_queue;
	struct sd_mutex req_wait_lock;
	struct list_head req_wait_queue;
	int nr_outstanding_reqs;

	/* used by SD_OP_RESET to wait for the outstanding requests */
	struct sd_mutex drain_lock;
	struct sd_cond drain_cond;
	int nr_drain_waiters;	/* # of requests waiting for the drain */
	int nr_drain_reqs;	/* # of SD_OP_RESET in nr_outstanding_reqs */
	/*
	 * # of NVMe commands in flight on a namespace of this node, which
	 * aren't in nr_outstanding_reqs: they go through local requests
	 * (see qe_get_ns()).
	 */
	int nr_nvmet_cmds;

	bool gateway_only;
	bool nosync;
	bool all_nodes_optimized;

	struct recovery_throttling rthrottling;

	struct work_queue *net_wqueue;
	struct work_queue *gateway_wqueue;
	struct work_queue *io_wqueue;
	struct work_queue *peer_wqueue;
	struct work_queue *reclaim_wqueue;
	struct work_queue *gateway_fwd_wqueue;
	struct work_queue *remove_wqueue;
	struct work_queue *remove_peer_wqueue;
	struct work_queue *deletion_wqueue;
	struct work_queue *recovery_wqueue;
	struct work_queue *recovery_notify_wqueue;
	struct work_queue *block_wqueue;
	struct work_queue *md_wqueue;
	struct work_queue *areq_wqueue;
	/*
	 * Dedicated to nvmet FLUSH's cluster_store_sync() offload
	 * (sheep/nvmet/nvmeof.c) -- deliberately not io_wqueue, which
	 * queue_local_request() also uses for every local plain object
	 * read/write: under sustained write load that queue stays saturated,
	 * so a flush queued behind it could wait indefinitely instead of just
	 * for its own sync.
	 */
	struct work_queue *nvmet_flush_wqueue;
	/* nvmet reservation changes, see handle_resv() */
	struct work_queue *nvmet_resv_wqueue;
	/*
	 * nvmet Get LBA Status, see handle_get_lba_status(): a scan reads
	 * every data object of the range, so not to hold up the others
	 */
	struct work_queue *nvmet_lbas_wqueue;
#ifdef HAVE_HTTP
	struct work_queue *http_wqueue;
#endif

	uatomic_bool use_journal;
	bool backend_dio;
	/* upgrade data layout before starting service if necessary*/
	bool upgrade;
	struct sd_stat stat;
	struct sd_cache_stat cache_stat;
	/* Objects the store keeps open and mapped at most, 0 for no limit */
	unsigned int max_store_cache;
};

struct disk {
	struct rb_node rb;
	char path[PATH_MAX];
	uint64_t space;
};

struct vdisk {
	struct rb_node rb;
	const struct disk *disk;
	uint64_t hash;
};

struct md {
	struct rb_root vroot;
	struct rb_root root;
	struct sd_rw_lock lock;
	uint64_t space;
	uint32_t nr_disks;
};

extern struct md md;

void update_node_disks(void);

struct siocb {
	uint32_t epoch;
	void *buf;
	uint32_t length;
	uint32_t offset;
	uint8_t ec_index;
	uint8_t copy_policy;
	uint8_t wildcard;
	/*
	 * The write has to be durable on return, even with nosync (see
	 * iocb_fua())
	 */
	bool fua;
	/*
	 * Creating an object copy on write (SD_FLAG_CMD_COW): the range of
	 * the object actually written, the rest of the data is the one of
	 * the parent. Only that range gets written if the object exists
	 * already (see default_create_and_write()).
	 */
	bool cow;
	uint32_t cow_offset;
	uint32_t cow_length;
};

/* This structure is used to pass parameters to vdi_* functions. */
struct vdi_iocb {
	const char *name;
	const char *tag;
	uint32_t data_len;
	uint64_t size;
	uint32_t base_vid;
	uint32_t snapid;
	bool create_snapshot;
	uint8_t copy_policy;
	uint8_t store_policy;
	uint8_t nr_copies;
	uint8_t block_size_shift;
	uint64_t time;
	uint32_t acl;
	uint32_t vdi_flags;
};

/* This structure is used to get information from sheepdog. */
struct vdi_info {
	uint32_t vid;
	uint32_t snapid;
	uint32_t free_bit;
	uint32_t vdi_flags;
	uint64_t create_time;
};

struct store_driver {
	struct list_node list;
	enum store_id id;
	const char *name;
	int (*init)(void);
	bool (*exist)(uint64_t oid, uint8_t ec_index);
	/* create_and_write must be an atomic operation*/
	int (*create_and_write)(uint64_t oid, const struct siocb *);
	int (*write)(uint64_t oid, const struct siocb *);
	int (*read)(uint64_t oid, const struct siocb *);
	int (*format)(void);
	int (*remove_object)(uint64_t oid, uint8_t ec_index);
	/* Drop what the store caches for the object, e.g. fds and maps */
	void (*forget_object)(uint64_t oid);
	int (*get_hash)(uint64_t oid, uint32_t epoch, uint8_t *sha1);
	/* Operations in recovery */
	int (*link)(uint64_t oid, uint32_t tgt_epoch);
	int (*update_epoch)(uint32_t epoch);
	int (*purge_obj)(uint32_t epoch);
	/* Operations for snapshot */
	int (*cleanup)(void);
};

/* backend store */
int peer_read_obj(struct request *req);
int peer_decref_object(struct request *req);

int default_init(void);
bool default_exist(uint64_t oid, uint8_t ec_index);
int default_create_and_write(uint64_t oid, const struct siocb *iocb);
int default_write(uint64_t oid, const struct siocb *iocb);
int default_read(uint64_t oid, const struct siocb *iocb);
int default_link(uint64_t oid, uint32_t tgt_epoch);
int default_update_epoch(uint32_t epoch);
int default_cleanup(void);
int default_format(void);
int default_remove_object(uint64_t oid, uint8_t ec_index);
void default_forget_object(uint64_t oid);
int default_get_hash(uint64_t oid, uint32_t epoch, uint8_t *sha1);
int default_purge_obj(uint32_t epoch);

int tree_init(void);
bool tree_exist(uint64_t oid, uint8_t ec_index);
int tree_create_and_write(uint64_t oid, const struct siocb *iocb);
int tree_write(uint64_t oid, const struct siocb *iocb);
int tree_read(uint64_t oid, const struct siocb *iocb);
int tree_link(uint64_t oid, uint32_t tgt_epoch);
int tree_update_epoch(uint32_t epoch);
int tree_cleanup(void);
int tree_format(void);
int tree_remove_object(uint64_t oid, uint8_t ec_index);
int tree_get_hash(uint64_t oid, uint32_t epoch, uint8_t *sha1);
int tree_purge_obj(uint32_t epoch);

int for_each_object_in_wd(int (*func)(uint64_t, const char *, uint32_t,
				      uint8_t, struct vnode_info *, void *),
			  bool, void *);
int for_each_object_in_stale(int (*func)(uint64_t oid, const char *path,
					 uint32_t epoch, uint8_t,
					 struct vnode_info *, void *arg),
			     void *arg);
int for_each_obj_path(int (*func)(const char *path));
int store_sync(void);
int cluster_store_sync(void);
size_t get_store_objsize(uint64_t oid);

extern struct list_head store_drivers;
#define add_store_driver(driver)				\
static void __attribute__((constructor)) add_ ## driver(void)	\
{								\
	list_add(&driver.list, &store_drivers);			\
}

static inline struct store_driver *find_store_driver(const char *name)
{
	struct store_driver *driver;

	list_for_each_entry(driver, &store_drivers, list) {
		if (strcmp(driver->name, name) == 0)
			return driver;
	}
	return NULL;
}

extern struct system_info *sys;
extern struct store_driver *sd_store;
extern char *obj_path;
extern char *epoch_path;

/* One should call this function to get sys->epoch outside main thread */
static inline uint32_t sys_epoch(void)
{
	return uatomic_read(&sys->cinfo.epoch);
}

static inline int sys_get_status(void)
{
	return sys->cinfo.status;
}

static inline void sys_set_status(int status)
{
	sys->cinfo.status = status;
}

static inline bool is_aligned_to_pagesize(void *p)
{
	return ((uintptr_t)p & (getpagesize() - 1)) == 0;
}

int create_listen_port(const char *bindaddr, int port);
#ifdef HAVE_RDMA
int rdma_create_listen_port(const char *bindaddr, int port);
#endif
int init_unix_domain_socket(const char *dir);
void unregister_listening_fds(void);

int init_store_driver(bool is_gateway);
int init_global_pathnames(const char *d, char *);
int init_base_path(const char *dir);
int init_disk_space(const char *d);
int lock_base_dir(const char *d);

int fill_vdi_state_list(const struct sd_req *hdr,
		struct sd_rsp *rsp, void *data);
int fill_vdi_lock_state(const struct sd_req *hdr,
			struct sd_rsp *rsp, void *data);
bool oid_is_readonly(uint64_t oid);
bool vid_is_snapshot(uint32_t vid);
int get_vdi_copy_number(uint32_t vid);
bool vdi_state_exists(uint32_t vid);
int get_vdi_copy_policy(uint32_t vid);
uint32_t get_vdi_object_size(uint32_t vid);
uint8_t get_vdi_block_size_shift(uint32_t vid);
uint32_t get_vdi_acl(uint32_t vid, uint32_t default_acl);
int get_obj_copy_number(uint64_t oid, int nr_zones);
int get_req_copy_number(struct request *req);
int add_vdi_state(uint32_t vid, uint32_t acl, int nr_copies, bool snapshot,
		  uint8_t cp, uint8_t bss, uint32_t parent_vid);
int add_vdi_state_unordered(uint32_t vid, uint32_t acl, int nr_copies,
			    bool snapshot, uint8_t cp, uint8_t bss,
			    uint32_t parent_vid);
int vdi_exist(uint32_t vid);
int vdi_create(const struct vdi_iocb *iocb, uint32_t *new_vid);
int vdi_snapshot(const struct vdi_iocb *iocb, uint32_t *new_vid,
		 uint32_t *old_vid);
int vdi_delete(const struct vdi_iocb *iocb, struct request *req);
void vdi_mark_deleted(uint32_t vid);
int vdi_lookup(const struct vdi_iocb *iocb, struct vdi_info *info);
void clean_vdi_state(void);
int sd_delete_vdi(const char *name);
int sd_lookup_vdi(const char *name, uint32_t *vid);
int sd_create_hyper_volume(const char *name, uint32_t *vdi_id);

int vdi_lock(struct vdi_lock_state *ls);
int vdi_unlock(struct vdi_lock_state *ls);
int vdi_can_alter_acl(uint32_t vid, uint32_t acl);
int vdi_alter_acl(uint32_t vid, uint32_t old_acl, uint32_t new_acl);
int vdi_set_acl_busy(uint32_t vid, uint64_t cookie,
		     const struct node_id *owner);
int vdi_clear_acl_busy(uint32_t vid, uint64_t cookie);
void vdi_release_acl_busy(const struct node_id *left);
bool vdi_is_locked(uint32_t vid);
bool vdi_is_acl_busy(uint32_t vid);
int acl_change_vdi(const struct sd_req *req);
int acl_replace_vdi(uint32_t acl, uint32_t old_vid, uint32_t new_vid);
void apply_vdi_lock_state(struct vdi_state *vs);
void create_vdi_state_checkpoint(int epoch);
int get_vdi_state_checkpoint(int epoch, uint32_t vid, void *data);
void free_vdi_state_checkpoint(int epoch);
void log_vdi_op_lock(uint32_t vid, const struct node_id *sender,
		     char *owner, uint32_t acl);
void log_vdi_op_unlock(uint32_t vid, const struct node_id *sender,
		       char *owner, uint32_t acl);
void log_vdi_op_acl_busy(uint32_t vid, bool set, uint64_t cookie,
			 const struct node_id *sender);
void log_vdi_op_resv(const struct sd_req *req, const void *data,
		     const struct node_id *sender);

/* NVMe reservations, see resv.c */
int resv_apply(struct vdi_resv_state *rs, const uint8_t *hostid,
	       const struct sd_req *req, struct resv_events *ev);
int resv_check(const struct vdi_resv_state *rs, const uint8_t *hostid,
	       bool write);
bool resv_is_holder(const struct vdi_resv_state *rs, int i);
bool resv_needs_drain(const struct sd_req *req);
void resv_reset(struct vdi_resv_state *rs);
bool resv_load(struct vdi_resv_state *rs, const struct vdi_resv_record *rec);
int vdi_resv_load_apply(uint32_t vid, const struct vdi_resv_record *rec);
int vdi_resv_persist(const struct sd_req *req, const uint8_t *hostid);
int vdi_resv_load(uint32_t vid);
int vdi_resv_clear_record(uint32_t vid, const struct sd_inode_header *inode);
int vdi_resv_apply(const struct sd_req *req, const uint8_t *hostid);
int vdi_resv_check(uint32_t vid, const uint8_t *hostid, bool write,
		   uint32_t *seq);
int vdi_resv_get(uint32_t vid, struct vdi_resv_state *rs);
void vdi_resv_inherit(uint32_t old_vid, uint32_t new_vid);
bool vdi_is_working(uint32_t vid);
int vdi_resv_change(const struct sd_req *req, const uint8_t *hostid);
int vdi_resv_drain(uint32_t vid, uint32_t seq);
void log_vdi_op_coherence(uint32_t vid, bool validate,
			  const struct node_id *sender);
void play_logged_vdi_ops(void);
bool is_refresh_required(uint32_t vid);
void validate_myself(uint32_t vid);
void invalidate_other_nodes(uint32_t vid);
int inode_coherence_update(uint32_t vid, bool validate,
			   const struct node_id *sender);
void remove_node_from_participants(const struct node_id *left);
void run_vid_gc(uint32_t vid);

extern int ec_max_data_strip;

int read_vdis(char *data, int len, unsigned int *rsp_len);
int read_del_vdis(char *data, int len, unsigned int *rsp_len);

int get_vdi_attr(struct sheepdog_vdi_attr *vattr, int data_len, uint32_t vid,
		uint32_t *attrid, uint64_t ctime, bool write,
		bool excl, bool delete);

int local_get_node_list(const struct sd_req *req, struct sd_rsp *rsp,
			void *data, const struct sd_node *sender);

struct vnode_info *grab_vnode_info(struct vnode_info *vnode_info);
struct vnode_info *get_vnode_info(void);
void put_vnode_info(struct vnode_info *vinfo);
struct vnode_info *alloc_vnode_info(const struct rb_root *);
struct vnode_info *get_vnode_info_epoch(uint32_t epoch,
					struct vnode_info *cur_vinfo);
int get_nodes_epoch(uint32_t epoch, struct vnode_info *cur_vinfo,
		    struct sd_node *nodes, int len);

void wait_get_vdis_done(void);

int get_nr_copies(struct vnode_info *vnode_info);
int get_zones_nr_from(struct rb_root *nroot);

void wakeup_requests_on_epoch(void);
void wakeup_requests_on_oid(uint64_t oid);
void wakeup_all_requests(void);
int wait_for_requests_drain(const struct request *req, int timeout,
			    int (*drained)(void));
void wakeup_drain_waiters(void);
void resume_suspended_recovery(void);

int create_cluster(int port, int64_t zone, int nr_vnodes,
		   bool explicit_addr);
int leave_cluster(void);
bool sys_lease_expired(void);
bool get_cluster_uuid(const struct cluster_info *cinfo, uint8_t *uuid);
unsigned int sys_lease_ttl(void);
int send_join_request(void);

void queue_cluster_request(struct request *req);

int prepare_iocb(uint64_t oid, const struct siocb *iocb, bool create);
int err_to_sderr(const char *path, uint64_t oid, int err);
int discard(int fd, uint64_t start, uint32_t end);
bool store_id_match(enum store_id id);

int update_epoch_log(uint32_t epoch, struct sd_node *nodes, size_t nr_nodes);
int remove_epoch_log(uint32_t epoch);
int inc_and_log_epoch(void);

extern char *config_path;
int set_cluster_config(const struct cluster_info *cinfo);
int set_node_space(uint64_t space);
int get_node_space(uint64_t *space);
bool is_cluster_formatted(void);
bool was_cluster_shutdowned(void);
int set_cluster_shutdown(bool);

int store_file_write(void *buffer, size_t len);
void *store_file_read(void);

int epoch_log_read(uint32_t epoch, struct sd_node *nodes,
				int len, int *nr_nodes);
int epoch_log_read_with_timestamp(uint32_t epoch, struct sd_node *nodes,
				int len, int *nr_nodes, time_t *timestamp);
int epoch_log_read_remote(uint32_t epoch, struct sd_node *nodes,
				int len, int *nr_nodes, time_t *timestamp,
				struct vnode_info *vinfo);
uint32_t get_latest_epoch(void);
void init_config_path(const char *base_path);
int init_config_file(void);
int get_obj_list(const struct sd_req *, struct sd_rsp *, void *);
int objlist_cache_cleanup(uint32_t vid);
void objlist_cache_format(void);

int start_recovery(struct vnode_info *cur_vinfo, struct vnode_info *, bool,
		   bool);
bool oid_in_recovery(uint64_t oid);
bool node_in_recovery(void);
void get_recovery_state(struct recovery_state *state);
void set_recovery(struct recovery_throttling *rthrottling);
struct recovery_throttling get_recovery(void);

int sd_write_object(uint64_t oid, char *data, unsigned int datalen,
		    uint64_t offset, bool create);
int sd_write_object_fwd(uint64_t oid, char *data, unsigned int datalen,
			uint64_t offset, bool create, uint16_t flags);
int sd_write_object_sync_reclaim(uint64_t oid, char *data,
				 unsigned int datalen, uint64_t offset);
int sd_write_object_tgt(uint64_t oid, uint64_t cow_oid,
			char *data, unsigned int datalen,
			uint64_t offset, bool create);
int sd_read_object(uint64_t oid, char *data, unsigned int datalen,
		   uint64_t offset);
int sd_read_object_fwd(uint64_t oid, char *data, unsigned int datalen,
		   uint64_t offset);
void sd_write_object_async(uint64_t oid, uint64_t cow_oid,
			   char *data, unsigned int datalen,
			   uint64_t offset, bool create, uint16_t flags,
			   local_req_cb_t done, void *arg);
void sd_read_object_async(uint64_t oid, char *data, unsigned int datalen,
			  uint64_t offset, local_req_cb_t done, void *arg);
int sd_remove_object(uint64_t oid);
int sd_dec_object_refcnt(uint64_t data_oid, uint32_t generation,
			 uint32_t refcnt);

struct request_iocb *local_req_init(void);
int exec_local_req(struct sd_req *rq, void *data);
int exec_local_req_async(struct sd_req *rq, void *, struct request_iocb *);
void exec_local_req_cb(struct sd_req *rq, void *data,
		       local_req_cb_t done, void *arg);
int local_req_wait(struct request_iocb *iocb);

void local_request_init(void);

int objlist_cache_insert(uint64_t oid);
void objlist_cache_remove(uint64_t oid);

void put_request(struct request *req);
void get_request(struct request *req);
void requeue_request(struct request *req, unsigned int max_delay);

int sheep_bnode_writer(uint64_t oid, void *mem, unsigned int len,
		       uint64_t offset, uint32_t flags, int copies,
		       int copy_policy, bool create, bool direct);
int sheep_bnode_reader(uint64_t oid, void **mem, unsigned int len,
		       uint64_t offset);

/* Operations */

const struct sd_op_template *get_sd_op(uint8_t opcode);
const char *op_name(const struct sd_op_template *op);
bool is_cluster_op(const struct sd_op_template *op);
bool is_local_op(const struct sd_op_template *op);
bool is_peer_op(const struct sd_op_template *op);
bool is_gateway_op(const struct sd_op_template *op);
bool is_force_op(const struct sd_op_template *op);
bool is_logging_op(const struct sd_op_template *op);
bool has_process_work(const struct sd_op_template *op);
bool has_prepare_work(const struct sd_op_template *op);
void do_prepare_work(struct work *work);
bool has_process_fast(const struct sd_op_template *op);
void do_process_fast(struct work *work);
bool has_process_main(const struct sd_op_template *op);
void do_process_work(struct work *work);
int do_process_main(const struct sd_op_template *op, const struct sd_req *req,
		    struct sd_rsp *rsp, void *data,
		    const struct sd_node *sender);
int gateway_to_peer_opcode(int opcode);
int peer_write_obj(struct request *req);
int peer_create_and_write_obj(struct request *req);

extern uint32_t last_gathered_epoch;

static inline bool vnode_is_local(const struct sd_vnode *v)
{
	return node_id_cmp(&v->node->nid, &sys->this_node.nid) == 0;
}

static inline bool node_is_local(const struct sd_node *n)
{
	return node_eq(n, &sys->this_node);
}

/*
 * If the object is read-only, the fragmentation doesn't happen.  In addition,
 * if the object is unlikely to be accessed sequentially, the fragmentation is
 * not a problem.  We can make such objects sparse so that we can use spaces
 * more efficiently.
 */
static inline bool is_sparse_object(uint64_t oid)
{
	return is_ledger_object(oid) || is_vdi_obj(oid);
}

/* gateway operations */
int gateway_read_obj(struct request *req);
int gateway_write_obj(struct request *req);
int gateway_create_and_write_obj(struct request *req);
int gateway_remove_obj(struct request *req);
int gateway_decref_object(struct request *req);

bool is_erasure_oid(uint64_t oid);
uint8_t local_ec_index(struct vnode_info *vinfo, uint64_t oid);

/*
 * return true if the request updates a data_vdi_id field of a vdi object
 *
 * XXX: we assume that VMs don't update the inode header and the data_vdi_id
 * field at the same time.
 */
static inline bool is_data_vid_update(const struct sd_req *hdr)
{
	return is_vdi_obj(hdr->obj.oid) &&
		data_vid_offset(0) <= hdr->obj.offset &&
		hdr->obj.offset + hdr->data_length <=
			data_vid_offset(SD_INODE_DATA_INDEX);
}

/*
 * A write to the ACL members in metadata[] or to vdi_flags, which holds
 * SD_VDI_FLAG_DENY; vdi_flags directly precedes metadata[].
 */
static inline bool is_metadata_vid_update(const struct sd_req *hdr)
{
	return is_vdi_obj(hdr->obj.oid) &&
		offsetof(struct sd_inode_header, vdi_flags) <=
			hdr->obj.offset &&
		hdr->obj.offset + hdr->data_length <=
		metadata_vid_offset(SD_INODE_META_INDEX * 4);
}

/*
 * A write to an inode which reaches from the header into data_vdi_id[],
 * like the rewrite of the full inode of an ACL when 'dog acl remove vdi'
 * takes a VDI out of it. The index updates for new data objects of a VDI
 * start within data_vdi_id[], so they don't match.
 */
static inline bool is_inode_table_rewrite(const struct sd_req *hdr)
{
	return is_vdi_obj(hdr->obj.oid) &&
		hdr->obj.offset < data_vid_offset(0) &&
		hdr->obj.offset + hdr->data_length > data_vid_offset(0);
}

/*
 * A write to the vdi_epoch of an inode.  Adding a VDI to an ACL or removing
 * it writes the slot in data_vdi_id[] of the ACL first, then max_data_id_nr
 * and vdi_epoch, so this tells that the VDIs of the ACL changed without
 * rewriting the whole inode.
 */
static inline bool is_vdi_epoch_update(const struct sd_req *hdr)
{
	size_t start = offsetof(struct sd_inode_header, vdi_epoch);

	return is_vdi_obj(hdr->obj.oid) &&
		hdr->obj.offset <= start &&
		hdr->obj.offset + hdr->data_length >=
		start + sizeof(((struct sd_inode_header *)0)->vdi_epoch);
}

/* store layout migration */
int sd_migrate_store(int from, int to);

struct sockfd *sheep_get_sockfd(const struct node_id *);
void sheep_put_sockfd(const struct node_id *, struct sockfd *);
void sheep_del_sockfd(const struct node_id *, struct sockfd *);
int sheep_exec_req(const struct node_id *nid, struct sd_req *hdr, void *data);
bool sheep_need_retry(uint32_t epoch);

/* journal_file.c */
int journal_file_init(const char *path, size_t size, bool skip);
void clean_journal_file(const char *p);
int
journal_write_store(uint64_t oid, const char *buf, size_t size, off_t, bool);
int journal_remove_object(uint64_t oid);

/* md.c */
bool md_add_disk(const char *path, bool);
uint64_t md_init_space(void);
const char *md_get_object_dir(uint64_t oid);
int md_handle_eio(const char *);
bool md_exist(uint64_t oid, uint8_t ec_index, char *path);
int md_get_stale_path(uint64_t oid, uint32_t epoch, uint8_t ec_index, char **);
uint32_t md_get_info(struct sd_md_info *info);
int md_plug_disks(char *disks);
int md_unplug_disks(char *disks);
uint64_t md_get_size(uint64_t *used);
uint32_t md_nr_disks(void);

static inline bool is_stale_path(const char *path)
{
	return !!strstr(path, ".stale");
}

static inline bool is_stale_dentry(const char *dentry)
{
	return !!strstr(dentry, ".");
}

static inline bool is_tmp_dentry(const char *dentry)
{
	return !!strstr(dentry, ".tmp");
}

static inline bool is_ec_dentry(const char *dentry)
{
	return !!strstr(dentry, "_");
}

/* http.c */
#ifdef HAVE_HTTP
int http_init(const char *options);
#endif /* END BUILD_HTTP */

#ifdef HAVE_NFS
int nfs_init(const char *options);
int nfs_create(const char *name);
int nfs_delete(const char *name);
#endif

extern bool wildcard_recovery;

struct request *alloc_request(struct client_info *ci, uint32_t data_length);
void queue_request(struct request *req);
void free_request(struct request *req);
void clear_client_info(struct client_info *ci);

#ifdef HAVE_RDMA
void rdma_send_reply(struct client_info *ci);
void rdma_destroy_connection(struct client_info *ci);
#endif

/* How long SD_OP_RESET waits for the node to become idle */
#define RESET_DRAIN_TIMEOUT 30 /* seconds */

#ifdef HAVE_NVMET
/*
 * Why the target stops a controller, which decides what CSTS reports to a
 * host still reading it, see ctrl_stop()
 */
enum nofuse_ctrl_stop {
	CTRL_STOP_FATAL,	/* association lost: CSTS.CFS */
	CTRL_STOP_RESET,	/* Controller Level Reset: CSTS.RDY cleared */
	CTRL_STOP_SHUTDOWN,	/* subsystem or node going away: CSTS.SHST */
	CTRL_STOP_SUBSYS_RESET,	/* NVM Subsystem Reset: CSTS.NSSRO */
};

int nvmet_register_subsystem(uint32_t subsys_id, const char *subsysnqn);
int nvmet_unregister_subsystem(uint32_t subsys_id, enum nofuse_ctrl_stop how);
/* the cluster is formatted, see cluster_make_fs() */
void nvmet_reset_subsystems(void);
/*
 * Queues (vid, old_acl, new_acl) for the nofuse thread's own event
 * loop to pick up and pass to nvmet_register_namespace()/
 * nvmet_unregister_namespace(); safe to call from the main thread,
 * unlike those two (which block on cluster round-trips).
 */
void nvmet_notify_acl_change(uint32_t vid, uint32_t old_acl,
			     uint32_t new_acl);
void nvmet_notify_node_change(const struct sd_node *node, bool joined);
void nvmet_notify_recovery_change(bool in_recovery);
void nvmet_notify_member_change(uint32_t acl);
/* Unregister the namespace backed by a deleted VDI */
void nvmet_notify_vdi_delete(uint32_t vid);
/* The header of a namespace VDI changed, see SD_OP_NOTIFY_NS_CHANGE */
void nvmet_notify_ns_change(uint32_t vid);
/* see vdi_resv_drain() */
int nvmet_resv_drain(uint32_t vid, uint32_t seq, int timeout_ms);
/* see local_reset() */
int nvmet_reset_ctrls(void);
int nvmet_subsys_reset_ctrls(void);
/* see resv_apply() */
void nvmet_notify_resv(uint32_t vid, const struct resv_events *ev);
#endif

#endif
