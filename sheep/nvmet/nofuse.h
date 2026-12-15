/* SPDX-License-Identifier: DUAL GPL-2.0/BSD */
/*
 * nvmet.h
 * Common definitions for NVMe-over-TCP userspace daemon
 *
 * Copyright (c) 2021 Hannes Reinecke <hare@suse.de>. All rights reserved.
 */
#ifndef __NVMET_H__
#define __NVMET_H__

#include <sys/types.h>
#include <sys/time.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

#include "sheep_priv.h"
#include <string.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <uuid/uuid.h>
#ifdef HAVE_IO_URING
#include <liburing.h>
#endif

#ifdef HAVE_GNUTLS
#include <gnutls/gnutls.h>
#else
#include <openssl/ssl.h>
#endif

#include "nvme.h"
#include "tcp.h"

#ifdef HAVE_RDMA
extern bool rdma_debug;
#endif
extern bool tcp_debug;
extern bool cmd_debug;
extern bool port_debug;
extern bool fuse_debug;

extern struct list_head device_linked_list;
extern struct list_head port_linked_list;

#define NVME_NR_AEN_COMMANDS	4
#define NVMF_AQ_DEPTH		32
#define NVMF_SQ_DEPTH		128
#define NVMF_NUM_QUEUES		255

/*
 * Max per-command data transfer size. Backs ep->mdts (and the advertised
 * NVMe Identify Controller MDTS field), and sizes the RDMA per-qe data
 * buffer in rdma_create_queue_recv_pool() -- unlike tcp_acquire_tag(),
 * which malloc()s qe->data to the exact request size, RDMA pre-allocates
 * and pre-registers qe->data once up front, so it must be big enough to
 * hold the largest transfer a host is allowed to request.
 */
#define NVMF_MDTS_SIZE		0x10000
/* In-capsule data the TCP transport accepts, like Linux nvmet-tcp */
#define NVMF_TCP_INLINE_DATA_SIZE	0x4000

/*
 * Default logical block size of a namespace. 4K matches the granularity
 * sheepdog's own store and io_uring backend operate at, so reads/writes/
 * discards never need sub-block read-modify-write. A Format NVM command
 * can switch a namespace to any of the LBA formats below, recorded in
 * the nvme_lba_shift of its inode header (see ns_lba_shift()).
 */
#define NVME_BLOCK_SIZE		4096
#define NVME_BLOCK_SHIFT	12
/*
 * The LBA sizes of the LBA formats (the index in lbaf[] of Identify
 * Namespace) as power-of-2 exponents: 512, 4K, 8K, 16K and 32K.
 */
static const uint8_t nvme_lbaf_shift[] = { 9, 12, 13, 14, 15 };
#define NVME_NR_LBAF		ARRAY_SIZE(nvme_lbaf_shift)
/* the largest of them, see DMRSL */
#define NVME_MAX_BLOCK_SHIFT	15
/* sheepdog objects per Dataset Management range, see DMRSL */
#define DSM_MAX_OBJECTS		256

/*
 * How many times to chase a live SD_RES_INODE_INVALIDATED before giving
 * up: under concurrent multipath writes to the same VDI, every refresh
 * can race a fresh invalidation from another node, and each attempt costs
 * a full cluster coherence round-trip, so retrying forever can stall the
 * daemon under contention instead of making progress. Also bounds the
 * retries of writes to data objects found removed (SD_RES_NO_OBJ).
 */
#define INODE_MAX_RETRY 5

#define MAX_NQN_SIZE		256
#define MAX_ALIAS_SIZE		64

#define MAX_NSID		SD_MAX_NSID
/* entries of the Reservation Notification log page of a controller */
#define NOFUSE_RESV_LOG_SIZE	64
/*
 * ctrl->aen_pending bit of a Reservation Log Page Available AEN, which
 * has no bit in OAES, and _raise_aen() level for it
 */
#define NOFUSE_AEN_RESV		(1U << 30)
#define NOFUSE_AER_RESV		0x100
#define MAX_ANAGRPID		64

#define PAGE_SIZE		4096

#define KATO_INTERVAL	500	/* in ms as per spec */
#define RETRY_COUNT	2400	/* 2 min; multiplied with kato interval */


#define ADRFAM_STR_IPV4 "ipv4"
#define ADRFAM_STR_IPV6 "ipv6"
#define ADRFAM_STR_FC "fc"
#define ADRFAM_STR_IB "ib"
#define ADRFAM_STR_PCI "pci"
#define ADRFAM_STR_LOOP "loop"

#define NOFUSE_OUI 0x0efd37
#define NOFUSE_NVME_VER 0x00020400

enum { CONNECTED, STOPPED, DISCONNECTED };

extern unsigned long stopped;

struct ep_qe {
	int tag;
	struct nofuse_queue *ep;
	struct nofuse_namespace *ns;
	struct nvme_completion resp;
	struct iovec iovec;
	void *data;
	uint64_t data_len;
	uint64_t data_pos;
	uint64_t data_remaining;
	uint64_t iovec_offset;
	uint64_t data_addr;
	uint32_t data_key;
	struct ibv_mr *data_mr;

	/*
	 * Backing store for the inode-index write in
	 * uring_create_object_complete() (uring.c). sd_write_object_async()
	 * doesn't copy its data argument -- it just stores the pointer for
	 * the actual write to read later, asynchronously, on another
	 * thread. A stack-local variable there would be long gone by then;
	 * qe stays alive for the whole command, so this is.
	 */
	uint32_t inode_vid_buf;
	refcnt_t async_pending;
	uint32_t async_status;
	/* stale data object retries, see uring_write_object_complete() */
	unsigned int stale_retries;
	/*
	 * Distinguishes the initial kickoff call into ns_handle_qe() (res
	 * == -EINPROGRESS, nothing submitted yet) from the later completion
	 * call once all of a command's sub-I/Os have finished (also res
	 * == -EINPROGRESS, async_pending back down to 0) -- async_pending
	 * alone can't tell the two apart, since it reads 0 in both cases.
	 */
	bool async_started;
	struct list_node io_node;
	/*
	 * The I/O command was checked against the reservation of VDI
	 * resv_vid, after its change resv_seq, and is on the resv_inflight
	 * list of its namespace until qe_put_ns(), see ns_resv_admit().
	 */
	struct list_node resv_node;
	bool resv_tracked;
	uint32_t resv_vid;
	uint32_t resv_seq;
	/* CDW10 of a reservation command */
	uint32_t resv_cdw10;
	int ccid;
	int opcode;
	int fctype;
	bool busy;
	bool aen;
	bool fua;
};

enum { RECV_PDU, RECV_DATA, HANDLE_PDU };

/* A DH-HMAC-CHAP key, and the hash in its 'DHHC-1:XX:' header */
struct nofuse_dhchap_key {
	uint8_t key[64];
	size_t len;
	uint8_t hash;
};

struct nofuse_queue_auth {
	/*
	 * The keys of the host and the controller, and the hash and DH
	 * group to select, which auth_negotiate() reads from the host's
	 * VDI on every (re-)authentication of the queue: they may change
	 * while the host is connected, and each queue authenticates on its
	 * own thread.  A key with len 0 is not set; dhgroup is -1 if not set.
	 */
	struct nofuse_dhchap_key host_key;
	struct nofuse_dhchap_key ctrl_key;
	uint8_t hash;
	int dhgroup;
	unsigned int dhchap_step;
	unsigned int dhchap_status;
	unsigned char *dhchap_c1;
	unsigned char *dhchap_c2;
	unsigned char *dhchap_skey;
	unsigned int dhchap_skey_len;
#ifdef HAVE_GNUTLS
	gnutls_datum_t dh_privkey;
	gnutls_datum_t dh_pubkey;
#endif
	uint32_t dhchap_s1;
	uint32_t dhchap_s2;
	uint16_t dhchap_tid;
	uint8_t dh_gid;
	size_t dh_gid_size;
	uint8_t shash_id;
	uint8_t sc_c;
};

struct nofuse_queue {
	struct list_node node;
	pthread_t pthread;
	/*
	 * Set by terminate_queue() from other threads: the queue's own
	 * thread leaves its loop when io_evtfd wakes it up.
	 */
	uatomic_bool terminate;
	unsigned int trtype;
#ifdef HAVE_IO_URING
	struct io_uring uring;
	/*
	 * A NOP to send the pending AEN is queued on the uring, see
	 * queue_submit_aen().  Only used by the queue's own thread.
	 */
	bool aen_submitted;
#endif
	struct io_ops *io_ops;
	struct xp_ops *ops;
	struct nofuse_port *port;
	struct nofuse_ctrl *ctrl;
	struct ep_qe *qes;
	uint32_t qes_map[NVMF_SQ_DEPTH / 8];
	unsigned int qes_map_index;
	unsigned int qnum;
	int io_evtfd;
	int io_pollfd;
	int fd;
	union {
		struct {
			union nvme_tcp_pdu *recv_pdu;
			int recv_pdu_len;
			union nvme_tcp_pdu *send_pdu;
			int recv_state;
		} tcp;
#ifdef HAVE_RDMA
		struct {
			struct nvme_command *cmd;
			struct ibv_mr *cmd_mr;
			struct ibv_pd *pd;
			struct ibv_cq *rcq;
			struct ibv_cq *scq;
			struct ibv_comp_channel *comp;
			struct rdma_event_channel *ec;
			struct rdma_cm_id *id;
		} rdma;
#endif
	} transport;
	int allocated_qsize;
	int qsize;
	int state;
	int qid;
	int kato_interval;
	int maxr2t;
	int maxh2cdata;
	int mdts;
	struct list_head io_done_list;
	pthread_mutex_t io_done_lock;
	/*
	 * Set once tls_handshake() has been called for this ep, successfully
	 * or not. tcp_accept_connection() detects TLS by peeking the raw
	 * socket bytes for something that isn't a plaintext icreq header --
	 * which, once a handshake has happened, is *always* true (the bytes
	 * are ciphertext), so without this guard a caller that retries
	 * tcp_accept_connection() on -EAGAIN (start_queue()'s retry loop,
	 * when e.g. the rest of the icreq PDU hasn't arrived yet) ends up
	 * calling tls_handshake() a second time on an already-established
	 * session, corrupting it.
	 */
	bool tls_started;
	bool authenticated;
#ifdef HAVE_GNUTLS
	gnutls_session_t session;
	gnutls_psk_server_credentials_t psk_cred;
#else
	SSL_CTX *ctx;
	SSL *ssl;
#endif
	struct nofuse_queue_auth auth;
};

struct nofuse_subsystem {
	struct rb_node rb;
	struct sd_inode_header *inode;
	struct sd_mutex inode_lock;
	char nqn[MAX_NQN_SIZE];
	uint32_t id;
	enum nvme_subsys_type type;
	unsigned int qid_max;
	DECLARE_BITMAP(cntlid_map, 0xffff);
	struct sd_mutex cntlid_mutex;
	struct list_head ctrl_list;
	unsigned int cntlid_min;
	unsigned int cntlid_max;
	bool recycle_vid;
	bool wce;
	/*
	 * Held by subsys_root, by each controller and by each namespace
	 * of the subsystem, and by the lookup functions' callers.
	 */
	refcnt_t refcnt;
};

struct nofuse_namespace {
	struct rb_node rb;
	struct ns_ops *ops;
	struct nofuse_subsystem *subsys;
	uint32_t subsys_id;
	/*
	 * The NSID is the slot of the VDI in the ACL's data_vdi_id[] plus
	 * one, which stays the same when the VDI is replaced by a new one
	 * with a different VDI id 'vid'.
	 */
	uint32_t nsid;
	uint32_t vid;
	uint32_t ana_grpid;
	uuid_t uuid;
	size_t size;
	unsigned int blksize;
	bool readonly;
	bool enabled;
	bool registered;
	struct sd_inode *inode;
	struct sd_mutex inode_lock;
	/*
	 * Set while an asynchronous refresh of the inode above is in
	 * flight (vdi.c's vdi_refresh_inode_async()), guarded by
	 * inode_lock like the inode itself. Lets concurrent commands
	 * hitting SD_RES_INODE_INVALIDATED on the same namespace share
	 * a single refresh instead of each kicking off their own.
	 */
	bool refresh_pending;
	/*
	 * struct nofuse_refresh_waiter entries, guarded by inode_lock.
	 * refresh_waiters are completed by the refresh currently in
	 * flight; refresh_next_waiters arrived after that refresh had
	 * already been issued (so its result might predate the
	 * invalidation they observed) and get a refresh of their own,
	 * issued as soon as the current one completes.
	 */
	struct list_head refresh_waiters;
	struct list_head refresh_next_waiters;
	/*
	 * When writes to the VDI first failed with SD_RES_READONLY: it has
	 * become a snapshot, and the new working VDI is about to replace it
	 * (replace_namespace_vdi()). 0 if not.  See ns_readonly_status().
	 */
	time_t readonly_since;
	/*
	 * The I/O commands in flight which were checked against the
	 * reservation (struct ep_qe resv_node), guarded by resv_lock, and
	 * the node in resv_ns_list, see nvmet_resv_drain().
	 */
	struct sd_mutex resv_lock;
	struct list_head resv_inflight;
	struct list_node resv_ns_node;
	/* loading the reservation is queued, see ns_resv_admit() */
	bool resv_loading;
	/*
	 * Held by ns_root (until unregister_namespace() takes it out), by
	 * each lookup_namespace() caller -- for I/O commands through qe_get_ns(),
	 * dropped by qe_put_ns() when the tag is released -- and by each
	 * inode refresh read in flight. The last put_namespace() frees it.
	 */
	refcnt_t refcnt;
};

/*
 * Someone waiting for an inode refresh of a namespace to complete,
 * see refresh_inode_async_wait(). ->done() runs from the completion
 * of the refresh read (on the main thread or a gateway worker, see
 * exec_local_req_cb()), without inode_lock held, with the result of the
 * refresh read; ns->inode has already been updated on success.
 */
struct nofuse_refresh_waiter {
	struct list_node node;
	void (*done)(struct nofuse_refresh_waiter *w, int result);
};

struct nofuse_disc_port {
	struct list_node node;
	/* the generation of the discovery log page, see genctr */
	unsigned long gen;
	uint16_t portid;
	uint8_t trtype;
	uint8_t adrfam;
	char traddr[NVMF_TRADDR_SIZE];
	char trsvcid[NVMF_TRSVCID_SIZE];
};

struct nofuse_port {
	struct list_node node;
	pthread_t pthread;
	struct xp_ops *ops;
	void *(*thread_func)(void *);
	struct list_head ep_list;
	pthread_mutex_t ep_mutex;
	int portid;
	union {
#ifdef HAVE_RDMA
		struct {
			struct rdma_event_channel *ec;
			struct rdma_cm_id *id;
		} rdma;
#endif
		struct {
			int listenfd;
			bool tls;
		} tcp;
	} transport;
	struct nofuse_disc_port disc;
};

struct nofuse_ctrl {
	struct list_node node;
	pthread_mutex_t ctrl_mutex;
	struct nofuse_subsystem *subsys;
	char hostnqn[MAX_NQN_SIZE + 1];
	/*
	 * The host has a DH-HMAC-CHAP key for the subsystem, ie may
	 * authenticate; its VDI may also just hold retained TLS PSKs.
	 */
	bool host_configured;
	struct nofuse_queue *ep[NVMF_NUM_QUEUES + 1];
	uint32_t ns_changed_log[1024];
	/*
	 * A DH-HMAC-CHAP key of the host resp. the controller was set at
	 * connect time, so the host has to authenticate.  The keys
	 * themselves are read again for each authentication.
	 */
	bool host_key;
	bool ctrl_key;
	/* the Host Identifier, which reservations go by */
	uuid_t hostid;
	/*
	 * The Reservation Notification log page, a FIFO of the entries
	 * not read yet, and the Reservation Notification Mask of each
	 * NSID, see raise_resv_aen().  Guarded by ctrl_mutex.
	 */
	struct nvme_pr_log resv_log[NOFUSE_RESV_LOG_SIZE];
	unsigned int resv_log_head;
	unsigned int resv_log_nr;
	uint64_t resv_log_count;
	uint64_t resv_log_lost;
	uint8_t resv_mask[MAX_NSID];
	int cntlid;
	int kato;
	int kato_countdown;
	/*
	 * When the controller started to go away, ie its commands to quiesce
	 * (see disconnect_ctrl_queues()); guarded by ctrl_mutex.
	 */
	uint64_t quiesce_start;
	uint16_t num_queues;
	uint16_t max_queues;
	uint32_t aen_enabled;
	/*
	 * LBA Status Information Report Interval, if set; the default is
	 * the Poll Interval, see handle_set_features()
	 */
	uint16_t lba_status_lsiri;
	bool lba_status_lsiri_set;
	uint32_t aen_masked;
	uint32_t aen_pending;
	/* the controller registers, guarded by ctrl_mutex */
	uint64_t csts;
	uint64_t cc;
	bool authenticated;
};

#define ctrl_info(e, f, x...)					\
	if (cmd_debug) {					\
		if ((e)->ctrl) {				\
			sd_debug("ctrl %d qid %d: " f,		\
			       (e)->ctrl->cntlid,		\
			       (e)->qid, ##x);			\
		} else {					\
			sd_debug("ep %d: " f,			\
				 (e)->qnum, ##x);		\
		}						\
	}

#define ctrl_err(e, f, x...)					\
	do {							\
		if ((e)->ctrl) {				\
			sd_err("ctrl %d qid %d: " f,		\
				(e)->ctrl->cntlid,		\
				(e)->qid, ##x);			\
		} else {					\
			sd_err("ep %d: " f,			\
			       (e)->qnum, ##x);			\
		}						\
	} while (0)

#define port_info(i, f, x...)			\
	if (port_debug) {			\
		sd_debug("port %d: " f,		\
			 (i)->portid, ##x);	\
	}

#define port_err(i, f, x...)			\
	sd_err("port %d: " f,			\
	       (i)->portid, ##x)

/* The index of the LBA format with an LBA size of 2^shift, or -1 */
static inline int nvme_lbaf_index(unsigned int shift)
{
	for (int i = 0; i < (int)NVME_NR_LBAF; i++)
		if (nvme_lbaf_shift[i] == shift)
			return i;
	return -1;
}

/*
 * The LBA size exponent of a namespace VDI, as set by a Format NVM command
 * (see handle_format()); 0, as on VDIs never formatted, or anything else
 * not among the LBA formats, means the default.
 */
static inline unsigned int ns_lba_shift(const struct sd_inode_header *hdr)
{
	if (nvme_lbaf_index(hdr->nvme_lba_shift) < 0)
		return NVME_BLOCK_SHIFT;
	return hdr->nvme_lba_shift;
}

static inline void set_response(struct nvme_completion *resp,
				uint16_t ccid, uint16_t status)
{
	resp->command_id = ccid;
	resp->status = status << 1;
}

static inline void kato_reset_counter(struct nofuse_ctrl *ctrl)
{
	if (ctrl)
		ctrl->kato_countdown = ctrl->kato;
}

/*
 * The AENs to send on the admin queue 'ep'.  Only for the queue's own
 * thread: with io_uring the AEN is sent when the NOP queued by
 * queue_submit_aen() completes, so none is to be sent until then.
 */
static inline uint32_t aen_pending(struct nofuse_queue *ep)
{
	struct nofuse_ctrl *ctrl = ep->ctrl;

	if (!ctrl)
		return 0;
#ifdef HAVE_IO_URING
	if (ep->aen_submitted)
		return 0;
#endif
	return ctrl->aen_pending & ~ctrl->aen_masked;
}

void raise_aen(const char *subsysnqn, uint16_t cntlid, int level);
void raise_ns_changed_aen(struct nofuse_subsystem *subsys, uint32_t nsid);
void raise_ana_changed_aen(struct nofuse_subsystem *subsys);
void raise_disc_changed_aen(struct nofuse_subsystem *subsys);
void raise_resv_aen(struct nofuse_subsystem *subsys, uint32_t nsid,
		    const struct resv_events *ev);
int read_resv_log(struct nofuse_ctrl *ctrl, struct nvme_pr_log *log);

void get_random_bytes(uint8_t *bytes, uint32_t len);
int auth_gen_session_key(struct nofuse_queue_auth *auth,
			 const uint8_t *public_key, size_t public_key_len,
			 uint8_t *sess_key, size_t sess_key_len);
int auth_ctrl_exponential(struct nofuse_queue_auth *auth,
			  uint8_t *cval, size_t dh_keysize);
int setup_dhgroup(struct nofuse_queue *ep, uint8_t dh_gid);
bool auth_hmac_supported(int hmac);
unsigned int auth_dhgroup_bits(int dh_gid);
int auth_host_hash(struct nofuse_queue *ep, uint8_t *response,
		   unsigned int shash_len);
int auth_ctrl_hash(struct nofuse_queue *ep, uint8_t *response,
		   unsigned int shash_len);
int auth_generate_psk(struct nofuse_queue_auth *auth, uint8_t *psk,
		      size_t psk_len);
int handle_auth_send(struct nofuse_queue *ep, struct ep_qe *qe,
		     struct nvme_command *cmd);
int handle_auth_receive(struct nofuse_queue *ep, struct ep_qe *qe,
			struct nvme_command *cmd);
int handle_auth_send_data(struct nofuse_queue *ep, struct ep_qe *qe);
int handle_request(struct nofuse_queue *ep, struct ep_qe *qe,
		   struct nvme_command *cmd);
int handle_data(struct nofuse_queue *ep, struct ep_qe *qe, int res);
int handle_aen(struct nofuse_queue *ep, struct ep_qe *qe);
int handle_flush_complete(struct nofuse_queue *ep, struct ep_qe *qe);
int send_aen(struct nofuse_queue *ep, int type);
int connect_queue(struct nofuse_queue *ep, uint16_t cntlid,
		  const char *hostnqn, const char *subsysnqn);
struct nofuse_queue *create_queue(void *id, struct nofuse_port *port);
void destroy_queue(struct nofuse_queue *ep);
/*
 * Hands qe to ep's own queue_thread (epoll_queue_thread()/
 * uring_queue_thread() in queue.c) via ep->io_done_list/ep->io_evtfd,
 * so ep/qe state is touched only from ep->pthread even when the caller
 * (e.g. nvmeof.c's flush_work_done(), called back from the work-queue
 * framework) is running on some other thread.
 */
void queue_defer_qe(struct nofuse_queue *ep, struct ep_qe *qe);

void *epoll_queue_thread(void *arg);
#ifdef HAVE_IO_URING
void *uring_queue_thread(void *arg);
#endif
void disconnect_subsys_ctrls(struct nofuse_subsystem *subsys,
			     enum nofuse_ctrl_stop how);
void disconnect_ctrl_queues(struct nofuse_ctrl *ctrl,
			    enum nofuse_ctrl_stop how);
void ctrl_stop(struct nofuse_ctrl *ctrl, enum nofuse_ctrl_stop how);
void nvmet_shutdown_ctrls(void);
void disconnect_ctrl_io_queues(struct nofuse_ctrl *ctrl);
void terminate_stale_ctrls(struct nofuse_subsystem *subsys,
			   uint16_t cntlid_min, uint16_t cntlid_max);

int default_subsys_type(const char *nqn);

int add_host(const char *nqn);
int del_host(const char *nqn);

int add_subsys(const char *nqn, int type);
int del_subsys(const char *nqn);

struct nofuse_port *add_port(unsigned int id, uint8_t transport,
			     const char *trmode, const char *traddr,
			     int trsvcid, int tls_keyring);
int del_port(struct nofuse_port *port);
int start_port(struct nofuse_port *port);
int stop_port(struct nofuse_port *port);
int add_ana_group(int portid, int ana_grpid, int ana_state);
int del_ana_group(int portid, int ana_grpid);

size_t ns_inode_len(struct sd_inode *inode);
uint16_t ns_readonly_status(struct nofuse_namespace *ns, uint64_t oid);
int refresh_inode_sync(struct nofuse_namespace *ns);
void refresh_inode_async(struct nofuse_namespace *ns);
void refresh_inode_async_wait(struct nofuse_namespace *ns,
			      struct nofuse_refresh_waiter *w);
void put_namespace(struct nofuse_namespace *ns);
struct nofuse_namespace *qe_get_ns(struct nofuse_queue *ep, struct ep_qe *qe,
				   uint32_t nsid);
void qe_put_ns(struct ep_qe *qe);
uint16_t nvmet_cqt(void);
uint16_t nvmet_connect_status(void);
void disc_nqn(char *nqn, size_t len);
void subsys_nqn(const struct nofuse_subsystem *subsys, char *nqn, size_t len);

/*
 * The queue is going away (see disconnect_queue()): don't submit any more
 * I/O for its commands, but fail them, so that they quiesce within CQT.
 */
static inline bool queue_quiescing(struct nofuse_queue *ep)
{
	return uatomic_is_true(&ep->terminate);
}
struct nofuse_namespace *lookup_namespace(struct nofuse_ctrl *ctrl,
					  uint32_t nsid);
int lookup_vdi_name(const char *vdiname, uint32_t acl, uint32_t *vid);
/*
 * NVMe status for a failed sheepdog request: if this node is going
 * away (being killed or shut down) return 'path error' as another
 * path may well still work, 'command interrupted' if the inode
 * metadata needs to be reloaded, or a non-retryable 'internal'
 * error for everything else.
 */
static inline uint16_t sd_res_to_nvme_status(int res)
{
	switch (res) {
	case SD_RES_INODE_INVALIDATED:
		return NVME_SC_CMD_INTERRUPTED;
	case SD_RES_KILLED:
	case SD_RES_SHUTDOWN:
	/*
	 * This node, or the one with a replica, is being reset (see
	 * queue_request()): retry once that is over.
	 */
	case SD_RES_RESET:
		return NVME_SC_CTRL_PATH_ERROR;
	default:
		return NVME_SC_INTERNAL | NVME_SC_DNR;
	}
}

/*
 * Whether to log a failed sheep request as an error: not if it failed only
 * because a node is being reset, which the host retries.
 */
static inline bool sd_res_log_err(int res)
{
	return res != SD_RES_RESET;
}

/* NVMe status for the outcome of a reservation change, see resv.c */
static inline uint16_t sd_res_to_resv_status(int res)
{
	switch (res) {
	case SD_RES_SUCCESS:
		return NVME_SC_SUCCESS;
	case SD_RES_RESV_CONFLICT:
		return NVME_SC_RESERVATION_CONFLICT | NVME_SC_DNR;
	case SD_RES_INVALID_PARMS:
		return NVME_SC_INVALID_FIELD | NVME_SC_DNR;
	case SD_RES_AGAIN:
		return NVME_SC_NS_NOT_READY;
	default:
		return sd_res_to_nvme_status(res);
	}
}

int ns_resv_admit(struct nofuse_queue *ep, struct ep_qe *qe, bool write);
void ns_resv_load(struct nofuse_namespace *ns);
bool is_resv_cmd(int opcode);
int handle_resv_complete(struct nofuse_queue *ep, struct ep_qe *qe);
int handle_format_complete(struct nofuse_queue *ep, struct ep_qe *qe);
int handle_get_lba_status_complete(struct nofuse_queue *ep, struct ep_qe *qe);

struct nvme_dsm_range;
int ns_discard_ranges(struct nofuse_queue *ep, struct nofuse_namespace *ns,
		      const struct nvme_dsm_range *range, int nr_ranges);
int ns_erase(struct nofuse_queue *ep, struct nofuse_namespace *ns);
bool nvmet_update_ns_format(struct nofuse_namespace *ns,
			    const struct sd_inode_header *hdr);
int ns_check_dsm_ranges(struct nofuse_queue *ep, struct nofuse_namespace *ns,
			const struct nvme_dsm_range *range, int nr_ranges);
int ana_log_entries(uint32_t subsys_id, unsigned int portid,
		    uint8_t *log, int log_len);
int identify_active_ns(struct nofuse_subsystem *subsys, uint32_t start_nsid,
		       char *id, size_t len, bool present);
int add_namespace(const char *subsysnqn, uint32_t nsid);
int del_namespace(const char *subsysnqn, uint32_t nsid);
int enable_namespace(const char *subsysnqn, uint32_t nsid);
int disable_namespace(const char *subsysnqn, uint32_t nsid);

struct nofuse_subsystem *lookup_subsystem_by_id(uint32_t subsys_id);
struct nofuse_subsystem *lookup_subsystem_by_nqn(const char *nqn);
void put_subsystem(struct nofuse_subsystem *subsys);

int subsys_alloc_cntlid(struct nofuse_subsystem *subsys,
			uint16_t *cntlid);
void subsys_dealloc_cntlid(struct nofuse_subsystem *subsys,
			   uint16_t cntlid);

int check_allowed_hosts(struct nofuse_subsystem *subsys, const char *hostnqn,
			bool *has_host_vdi);
int nofuse_check_allowed_hosts(struct nofuse_subsystem *subsys,
			       const char *hostnqn, bool *found);
size_t format_host_disc_log(const char *hostnqn, uint8_t *disc_log,
			    size_t disc_log_len);

bool nofuse_node_in_recovery(void);
unsigned int nofuse_genctr(void);

int read_dhchap_keys(const char *hostnqn, const char *subsysnqn,
		     struct nofuse_queue_auth *auth);
int get_tls_psk(const char *identity, void **key);
void add_generated_tls_psk(const char *identity, const char *hostnqn,
			   const char *subsysnqn, const uint8_t *key,
			   size_t key_len);

int nofuse_init(void);
void nofuse_exit(void);
#endif
