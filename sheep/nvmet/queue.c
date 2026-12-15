/* SPDX-License-Identifier: DUAL GPL-2.0/BSD */
/*
 * queue.c
 * connection handling for NVMe-over-TCP userspace daemon.
 *
 * Copyright (c) 2021 Hannes Reinecke <hare@suse.de>
 */
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <inttypes.h>
#include <arpa/inet.h>
#include <sys/poll.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>

#include "sheep.h"
#include "nofuse.h"
#include "ops.h"

unsigned long num_queues;

int connect_queue(struct nofuse_queue *ep, uint16_t cntlid,
		  const char *hostnqn, const char *subsysnqn)
{
	struct nofuse_ctrl *ctrl = NULL;
	bool has_host_vdi = false;
	struct nofuse_subsystem *subsys = NULL;
	char nqn[MAX_NQN_SIZE + 1];
	bool is_discovery = false, keep_ref = false;
	bool has_host_key = false, has_ctrl_key = false;
	struct nofuse_queue_auth keys;
	int ret = 0;

	/*
	 * The discovery subsystem (ID 0) may have a unique NQN (see
	 * disc_nqn()), but hosts may still use the well-known one.
	 */
	disc_nqn(nqn, sizeof(nqn));
	if (!strcmp(subsysnqn, NVME_DISC_SUBSYS_NAME) ||
	    !strcmp(subsysnqn, nqn))
		subsys = lookup_subsystem_by_id(0);
	else
		subsys = lookup_subsystem_by_nqn(subsysnqn);
	if (!subsys) {
		sd_err("subsystem '%s' not found", subsysnqn);
		return -EBUSY;
	}
	is_discovery = subsys->type == NVME_NQN_CUR;
	strcpy(nqn, subsys->nqn);
	sd_mutex_lock(&subsys->cntlid_mutex);
	if (ep->qid > 0) {
		struct nofuse_ctrl *c;

		list_for_each_entry(c, &subsys->ctrl_list, node) {
			if (strcmp(hostnqn, c->hostnqn) ||
			    strcmp(nqn, c->subsys->nqn) ||
			    c->cntlid != cntlid)
				continue;
			ctrl = c;
			break;
		}
		if (!ctrl) {
			sd_err("qid %d invalid cntlid %d",
			       ep->qid, cntlid);
			ret = -ENOENT;
			goto out_unlock;
		}
		if (ep->qid > ctrl->max_queues) {
			sd_err("invalid qid %d (max %d)",
			       ep->qid, ctrl->max_queues);
			ret = -EINVAL;
			goto out_unlock;
		}
		pthread_mutex_lock(&ctrl->ctrl_mutex);
		if (ctrl->ep[ep->qid]) {
			sd_err("qid %d already connected", ep->qid);
			ret = -EBUSY;
		} else {
			ctrl->ep[ep->qid] = ep;
			ep->ctrl = ctrl;
			ctrl->num_queues++;
		}
		pthread_mutex_unlock(&ctrl->ctrl_mutex);
		goto out_unlock;
	}

	if (!is_discovery) {
		ret = check_allowed_hosts(subsys, hostnqn, &has_host_vdi);
		if (ret != SD_RES_SUCCESS) {
			sd_err("rejecting host NQN '%s' for subsys '%s': %s",
			       hostnqn, nqn, sd_strerror(ret));
			ret = -EPERM;
			goto out_unlock;
		}
	}
	if (has_host_vdi) {
		/*
		 * Whether the host has to authenticate: rather fail the
		 * connect than let it in without if the keys can't be read.
		 */
		ret = read_dhchap_keys(hostnqn, nqn, &keys);
		if (ret < 0) {
			sd_err("failed to read the keys of host NQN '%s'",
			       hostnqn);
			goto out_unlock;
		}
		has_host_key = keys.host_key.len > 0;
		has_ctrl_key = keys.ctrl_key.len > 0;
		memset(&keys, 0, sizeof(keys));
	}
	sd_debug("Allocating new controller '%s' for '%s'",
		hostnqn, nqn);
	ctrl = malloc(sizeof(*ctrl));
	if (!ctrl) {
		sd_err("Out of memory allocating controller");
		ret = -ENOMEM;
		goto out_unlock;
	}
	memset(ctrl, 0, sizeof(*ctrl));
	ret = subsys_alloc_cntlid(subsys, &cntlid);
	if (ret < 0) {
		sd_err("error fetching cntlid");
		free(ctrl);
		goto out_unlock;
	}
	ctrl->max_queues = subsys->qid_max;
	sd_debug("using %d queues", ctrl->max_queues);
	ctrl->subsys = subsys;
	strcpy(ctrl->hostnqn, hostnqn);
	ctrl->host_configured = has_host_key || has_ctrl_key;
	ctrl->host_key = has_host_key;
	ctrl->ctrl_key = has_ctrl_key;
	ep->ctrl = ctrl;
	ctrl->ep[0] = ep;
	ctrl->num_queues = 1;
	ctrl->cntlid = cntlid;
	ctrl->kato_countdown = RETRY_COUNT;
	pthread_mutex_init(&ctrl->ctrl_mutex, NULL);
	INIT_LIST_NODE(&ctrl->node);
	list_add(&ctrl->node, &subsys->ctrl_list);
	/* The controller keeps the reference of the lookup */
	keep_ref = true;
out_unlock:
	sd_mutex_unlock(&subsys->cntlid_mutex);
	if (!keep_ref)
		put_subsystem(subsys);
	return ret;
}

/*
 * Async VDI I/O submitted for this queue's commands (uring_submit_read()/
 * uring_submit_write() in uring.c) completes later on the sheepdog main
 * thread, via put_request() -> uring_io_done()/uring_write_retry_done(),
 * which dereference qe->ep and lock ep->io_done_lock. destroy_queue()
 * below frees every qe (and the caller frees ep itself right after),
 * so a command still in flight when the connection dies would leave
 * that completion touching freed memory. Block until every busy
 * command's sub-I/Os have drained -- tcp_destroy_queue() used to just
 * warn about this ("still busy") and free anyway.
 */
static void wait_for_pending_io(struct nofuse_queue *ep)
{
	int i;
	bool pending;

	if (!ep->qes)
		return;

	do {
		pending = false;
		for (i = 0; i < ep->allocated_qsize; i++) {
			struct ep_qe *qe = &ep->qes[i];

			if (qe->busy && !qe->aen &&
			    refcount_read(&qe->async_pending) > 0) {
				pending = true;
				break;
			}
		}
		if (pending)
			usleep(1000);
	} while (pending);
}

static void disconnect_queue(struct nofuse_queue *ep)
{
	struct nofuse_ctrl *ctrl = ep->ctrl;
	/* the queue went away on its own, rather than being terminated */
	bool lost = uatomic_set_true(&ep->terminate);
	uint64_t start = 0, ms = 0;
	int qnum = 0;

	/*
	 * The connection broke, KATO expired, or the host closed it: if
	 * that was the admin queue the association is gone, so terminate
	 * the other queues of the controller as well, rather than have them
	 * process commands until they notice themselves.
	 * An I/O queue going away doesn't end the association: a host
	 * shutting down the controller tears down its I/O queues first and
	 * only then sends the CC.SHN Property Set on the admin queue, which
	 * would never be answered (and time out on the host) if the admin
	 * queue were terminated here. Only take the other I/O queues along;
	 * if the host is really gone, KATO expiry ends the admin queue.
	 */
	if (ctrl && lost) {
		if (ep->qid == 0)
			disconnect_ctrl_queues(ctrl, CTRL_STOP_FATAL);
		else
			disconnect_ctrl_io_queues(ctrl);
	}

	wait_for_pending_io(ep);

	if (ctrl) {
		pthread_mutex_lock(&ctrl->ctrl_mutex);
		start = ctrl->quiesce_start;
		pthread_mutex_unlock(&ctrl->ctrl_mutex);
	}
	/* not when only the I/O queues go, see disconnect_ctrl_io_queues() */
	if (start) {
		ms = (clock_get_monotonic() - start) / 1000000;
		if (nvmet_cqt() && ms > nvmet_cqt())
			ctrl_err(ep, "commands quiesced only after %"PRIu64
				 " ms, CQT is %u ms", ms, nvmet_cqt());
	}

	ep->ops->destroy_queue(ep);

	ep->state = DISCONNECTED;
	if (!ctrl)
		return;

	ctrl_info(ep, "disconnect queue");
	pthread_mutex_lock(&ctrl->ctrl_mutex);
	ep->ctrl = NULL;
	if (ctrl->ep[ep->qid]) {
		ctrl->ep[ep->qid] = NULL;
		ctrl->num_queues--;
		qnum = ctrl->num_queues;
	}
	pthread_mutex_unlock(&ctrl->ctrl_mutex);
	if (!qnum) {
		struct nofuse_subsystem *subsys = ctrl->subsys;
		unsigned int cntlid = ctrl->cntlid;

		sd_mutex_lock(&subsys->cntlid_mutex);
		sd_info("ctrl %u qid %d: deleting controller, commands "
			"quiesced after %"PRIu64" ms", cntlid, ep->qid, ms);
		list_del(&ctrl->node);
		free(ctrl);
		subsys_dealloc_cntlid(subsys, cntlid);
		sd_mutex_unlock(&subsys->cntlid_mutex);
		put_subsystem(subsys);
	}
}

static int start_queue(struct nofuse_queue *ep, void *id, int depth)
{
	int ret;

	ret = ep->ops->create_queue(ep, id, depth);
	if (ret) {
		sd_err("ep %d: Failed to create queue, error %d",
			ep->qnum, ret);
		return ret;
	}

retry:
	ret = ep->ops->accept_connection(ep);
	if (ret) {
		if (ret == -EAGAIN)
			goto retry;

		ep->ops->destroy_queue(ep);
		sd_err("ep %d: accept() failed with error %d", ep->qnum, ret);
		return ret;
	}

	ep->state = CONNECTED;
	return 0;
}

#ifdef HAVE_IO_URING
static struct io_uring_sqe *queue_submit_poll(struct nofuse_queue *ep,
					      int poll_flags)
{
	struct io_uring_sqe *sqe;
	int ret;

	sqe = io_uring_get_sqe(&ep->uring);
	if (!sqe) {
		sd_err("qid %d failed to get poll sqe", ep->qid);
		return NULL;
	}

	io_uring_prep_poll_add(sqe, ep->fd, poll_flags);
	io_uring_sqe_set_data(sqe, ep);

	ret = io_uring_submit(&ep->uring);
	if (ret <= 0) {
		sd_err("qid %d submit poll sqe failed, error %d",
		       ep->qid, ret);
		return NULL;
	}
	return sqe;
}

/*
 * A completed VDI read/write is handed back to this queue's own
 * io_uring loop via ep->io_evtfd, so that ep/qes_map state is only
 * ever touched from ep->pthread. &ep->io_evtfd is used as the sqe
 * user_data so the cqe dispatch can tell it apart from the socket
 * poll (data == ep) and I/O completions (data == a struct ep_qe *).
 */
static struct io_uring_sqe *queue_submit_io_evtfd_poll(struct nofuse_queue *ep)
{
	struct io_uring_sqe *sqe;
	int ret;

	sqe = io_uring_get_sqe(&ep->uring);
	if (!sqe) {
		sd_err("qid %d failed to get io evtfd poll sqe", ep->qid);
		return NULL;
	}

	io_uring_prep_poll_add(sqe, ep->io_evtfd, POLLIN);
	io_uring_sqe_set_data(sqe, &ep->io_evtfd);

	ret = io_uring_submit(&ep->uring);
	if (ret <= 0) {
		sd_err("qid %d submit io evtfd poll sqe failed, error %d",
		       ep->qid, ret);
		return NULL;
	}
	return sqe;
}

static int queue_submit_cancel(struct nofuse_queue *ep)
{
	struct io_uring_sqe *sqe;
	int ret;

	sqe = io_uring_get_sqe(&ep->uring);
	if (!sqe) {
		sd_err("qid %d failed to get poll sqe", ep->qid);
		return -ENOMEM;
	}

	io_uring_prep_cancel(sqe, ep, 0);
	io_uring_sqe_set_data(sqe, NULL);

	ret = io_uring_submit(&ep->uring);
	if (ret <= 0) {
		sd_err("qid %d submit cancel failed, error %d",
		       ep->qid, ret);
		return ret;
	}
	return 0;
}
#else
static inline int queue_submit_cancel(struct nofuse_queue *ep) { return 0; }
#endif

/*
 * Send one pending AEN on the admin queue 'ep', using an AER of the host.
 * With io_uring the AEN is sent when the NOP queued here completes.
 * Returns 1 if an AEN was sent or queued, 0 if the host has no AER
 * outstanding, or a negative error.  The callers call it again for the
 * next pending AEN.
 */
static int queue_submit_aen(struct nofuse_queue *ep)
{
	struct ep_qe *qe;
	int ret;
#ifdef HAVE_IO_URING
	struct io_uring_sqe *sqe;
#endif

	qe = ep->ops->get_aen(ep);
	if (!qe) {
		sd_info("qid %d no aen request", ep->qid);
		return 0;
	}
	qe->opcode = nvme_admin_async_event;
#ifdef HAVE_IO_URING
	sqe = io_uring_get_sqe(&ep->uring);
	if (!sqe) {
		sd_err("qid %d failed to get nop sqe", ep->qid);
		return 0;
	}

	io_uring_prep_nop(sqe);
	io_uring_sqe_set_data(sqe, qe);

	ret = io_uring_submit(&ep->uring);
	if (ret <= 0) {
		sd_err("qid %d submit nop failed, error %d",
		       ep->qid, ret);
		return ret;
	}
	/* Until the NOP completes aen_pending() returns 0 */
	ep->aen_submitted = true;
#else
	ret = handle_aen(ep, qe);
	if (ret) {
		ctrl_err(ep, "handle aen failed, error %d", ret);
		return ret;
	}
#endif
	return 1;
}

static void pop_disconnect(void *arg)
{
	struct nofuse_queue *ep = arg;

	disconnect_queue(ep);
}

static void pop_free(void *arg)
{
	struct nofuse_queue *ep = arg;
	struct nofuse_port *port = ep->port;
	struct nofuse_ctrl *ctrl = ep->ctrl;

	if (!port) {
		sd_err("no port set");
		return;
	}

	if (ctrl) {
		pthread_mutex_lock(&ctrl->ctrl_mutex);
		sd_err("ctrl %u still active", ctrl->cntlid);
		pthread_mutex_unlock(&ctrl->ctrl_mutex);
	}
	sd_debug("qid %d free queue", ep->qid);
	pthread_mutex_lock(&port->ep_mutex);
	list_del(&ep->node);
	pthread_mutex_unlock(&port->ep_mutex);
	close(ep->io_evtfd);
	pthread_mutex_destroy(&ep->io_done_lock);
	free(ep);
}

static void pop_epoll_close(void *arg)
{
	struct nofuse_queue *ep = arg;

	ep->state = STOPPED;
	close(ep->io_pollfd);
}

void queue_defer_qe(struct nofuse_queue *ep, struct ep_qe *qe)
{
	pthread_mutex_lock(&ep->io_done_lock);
	list_add_tail(&qe->io_node, &ep->io_done_list);
	pthread_mutex_unlock(&ep->io_done_lock);

	if (eventfd_write(ep->io_evtfd, 1) < 0)
		ctrl_err(ep, "tag %#x eventfd_write error %d", qe->tag, errno);
}

/*
 * Drains ep->io_done_list on ep's own queue_thread. Most entries are
 * namespace I/O completions destined for handle_data()/ns_handle_qe();
 * nvme_cmd_flush is the exception -- its work-queue-offloaded completion
 * (see nvmeof.c's flush_work_done(), called back on the shared work-queue
 * thread via queue_defer_qe() above) has no backend submission left to
 * do, just the response to send, so it completes directly instead of
 * going through a namespace backend that was never told about flush.
 */
static int queue_drain_io_done(struct nofuse_queue *ep)
{
	LIST_HEAD(done_list);
	struct ep_qe *qe, *next;
	int ret = 0;

	pthread_mutex_lock(&ep->io_done_lock);
	list_splice_init(&ep->io_done_list, &done_list);
	pthread_mutex_unlock(&ep->io_done_lock);

	list_for_each_entry_safe(qe, next, &done_list, io_node) {
		list_del(&qe->io_node);
		if (qe->opcode == nvme_cmd_flush)
			ret = handle_flush_complete(ep, qe);
		else if (is_resv_cmd(qe->opcode))
			ret = handle_resv_complete(ep, qe);
		else if (qe->opcode == nvme_admin_format_nvm)
			ret = handle_format_complete(ep, qe);
		else if (qe->opcode == nvme_admin_get_lba_status)
			ret = handle_get_lba_status_complete(ep, qe);
		else
			ret = handle_data(ep, qe, -EINPROGRESS);
	}
	return ret;
}

void *epoll_queue_thread(void *arg)
{
	struct nofuse_queue *ep = arg;
	sigset_t set;
	struct epoll_event ev;
	int retry = POLL_TIMEOUT * 1000 / ep->kato_interval;

	pthread_cleanup_push(pop_free, ep);

	sigemptyset(&set);
	sigaddset(&set, SIGPIPE);
	pthread_sigmask(SIG_BLOCK, &set, NULL);

	pthread_cleanup_push(pop_disconnect, ep);

	ep->io_pollfd = epoll_create(1);
	if (ep->io_pollfd < 0) {
		ctrl_err(ep, "epoll_create error %d", -errno);
		ep->state = STOPPED;
		goto out_disconnect;
	}
	ev.events = EPOLLIN;
	ev.data.fd = ep->fd;

	pthread_cleanup_push(pop_epoll_close, ep);

	if (epoll_ctl(ep->io_pollfd, EPOLL_CTL_ADD,
		      ep->fd, &ev) < 0) {
		ctrl_err(ep, "epoll_ctl add fd error %d", -errno);
		goto out_epoll_close;
	}
	ev.events = EPOLLIN;
	ev.data.fd = ep->io_evtfd;
	if (epoll_ctl(ep->io_pollfd, EPOLL_CTL_ADD,
		      ep->io_evtfd, &ev) < 0) {
		ctrl_err(ep, "epoll_ctl add io_evtfd error %d", -errno);
		goto out_epoll_close;
	}

	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
	while (ep->state == CONNECTED) {
		struct timeval tv;
		int ret;

		gettimeofday(&tv, NULL);
		pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
		ret = epoll_wait(ep->io_pollfd, &ev, 1, ep->kato_interval);
		pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
		if (ret < 0) {
			ctrl_err(ep, "poll error %d", ret);
			break;
		}
		if (!ret) {
			if (!ep->ctrl) {
				if (--retry)
					continue;
				ctrl_err(ep, "no controller timeout");
				ret = -ETIME;
				break;
			}
			ret = -EAGAIN;
			continue;
		}
		if (ev.data.fd == ep->io_evtfd) {
			eventfd_t val;

			eventfd_read(ep->io_evtfd, &val);
			if (uatomic_is_true(&ep->terminate)) {
				ctrl_info(ep, "terminating queue");
				break;
			}
			ret = queue_drain_io_done(ep);
			if (aen_pending(ep)) {
				ret = queue_submit_aen(ep);
				/* One AEN per AER; come back for the next one */
				if (ret > 0 && aen_pending(ep))
					eventfd_write(ep->io_evtfd, 1);
			}
			if (ret < 0) {
				ctrl_err(ep, "io_done error %d", ret);
				break;
			}
			continue;
		}
		ret = ep->ops->handle_msg(ep);
		if (ret == 0) {
			/*
			 * A KATO of 0 means the host disabled the Keep
			 * Alive Timer for this controller entirely (NVMe
			 * spec): never time out on it, rather than treating
			 * a countdown pinned at 0 as "expired" on every
			 * single command.
			 */
			if (!ep->ctrl->kato) {
				/* nothing to do */
			} else if (ep->qid != 0) {
				if (ep->ctrl->kato_countdown)
					continue;
				ret = -ETIME;
			} else {
				if (--ep->ctrl->kato_countdown > 0)
					continue;
				ctrl_err(ep, "kato timeout");
				ret = -ETIME;
			}
		}
		if (ret == -ENODATA) {
			ctrl_info(ep, "connection closed");
			break;
		}
		if (ret < 0) {
			ctrl_err(ep, "error %d retry %d", ret,
				 ep->ctrl ? ep->ctrl->kato_countdown : retry);
			break;
		}
	}
	pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
out_epoll_close:
	pthread_cleanup_pop(1);
out_disconnect:
	pthread_cleanup_pop(1);

	pthread_cleanup_pop(1);

	pthread_exit(NULL);

	return NULL;
}

#ifdef HAVE_IO_URING
static void pop_uring_exit(void *arg)
{
	struct nofuse_queue *ep = arg;

	ep->state = STOPPED;
	io_uring_queue_exit(&ep->uring);
}

void *uring_queue_thread(void *arg)
{
	struct nofuse_queue *ep = arg;
	struct io_uring_sqe *pollin_sqe = NULL;
	struct io_uring_sqe *io_evtfd_sqe = NULL;
	sigset_t set;
	int ret, retry = RETRY_COUNT;

	pthread_cleanup_push(pop_free, ep);

	sigemptyset(&set);
	sigaddset(&set, SIGPIPE);
	pthread_sigmask(SIG_BLOCK, &set, NULL);

	pthread_cleanup_push(pop_disconnect, ep);
	ret = io_uring_queue_init(32, &ep->uring, 0);
	if (ret) {
		sd_err("qid %d error %d creating uring",
		       ep->qid, ret);
		ep->state = STOPPED;
		goto out_disconnect;
	}

	pthread_cleanup_push(pop_uring_exit, ep);

	/* Do not cancel this thread during I/O */
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
	while (ep->state == CONNECTED) {
		struct io_uring_cqe *cqe;
		struct __kernel_timespec ts = {
			.tv_sec = (ep->kato_interval / 1000),
			.tv_nsec = (ep->kato_interval % 1000) * 1000 * 1000,
		};
		void *cqe_data;

		if (!pollin_sqe) {
			pollin_sqe = queue_submit_poll(ep, POLLIN);
			if (!pollin_sqe)
				break;
		}
		if (!io_evtfd_sqe) {
			io_evtfd_sqe = queue_submit_io_evtfd_poll(ep);
			if (!io_evtfd_sqe)
				break;
		}

		pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
		ret = io_uring_wait_cqe_timeout(&ep->uring, &cqe, &ts);
		pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
		if (ret < 0)
			goto skip_cqe;

		io_uring_cqe_seen(&ep->uring, cqe);
		cqe_data = io_uring_cqe_get_data(cqe);
		if (cqe_data == ep) {
			ret = cqe->res;
			if (ret < 0) {
				ctrl_err(ep, "poll error %d", ret);
				break;
			}
			if (ret & POLLERR) {
				ret = -ENODATA;
				ctrl_info(ep, "poll conn closed");
				break;
			}
			pollin_sqe = NULL;
			ret = ep->ops->handle_msg(ep);
		} else if (cqe_data == &ep->io_evtfd) {
			eventfd_t val;

			io_evtfd_sqe = NULL;
			eventfd_read(ep->io_evtfd, &val);
			if (uatomic_is_true(&ep->terminate)) {
				ctrl_info(ep, "terminating queue");
				break;
			}

			ret = queue_drain_io_done(ep);
			if (aen_pending(ep)) {
				ret = queue_submit_aen(ep);
				if (ret > 0)
					ret = 0;
			}
		} else if (cqe_data) {
			struct ep_qe *qe = cqe_data;
			if (qe->opcode == nvme_admin_async_event) {
				ep->aen_submitted = false;
				ret = handle_aen(ep, qe);
				/* Queue the NOP for the next pending AEN */
				if (!ret && aen_pending(ep)) {
					ret = queue_submit_aen(ep);
					if (ret > 0)
						ret = 0;
				}
			} else
				ret = handle_data(ep, qe, cqe->res);
		} else {
			ctrl_err(ep, "cancel cqe");
		}
	skip_cqe:
		if (ret == -EAGAIN || ret == -ETIME || ret == -EINPROGRESS) {
			if (!ep->ctrl) {
				if (--retry)
					continue;
				sd_err("qid %d no controller timeout",
				       ep->qid);
			} else if (!ep->ctrl->kato) {
				/*
				 * KATO 0: keep-alive disabled, never time
				 * out. kato_countdown tracks the *last
				 * negotiated* kato and gets reset to it on
				 * every command (kato_reset_counter()), so
				 * for a kato-less controller (e.g. the
				 * discovery controller) it is pinned at 0;
				 * falling through to the generic "ret < 0"
				 * check below would wrongly kill the queue
				 * on the very next idle poll.
				 */
				continue;
			} else {
				if (ep->qid != 0) {
					if (ep->ctrl->kato_countdown)
						continue;
				} else {
					if (--ep->ctrl->kato_countdown > 0)
						continue;
					ctrl_err(ep, "kato timeout");
				}
			}
		}
		/*
		 * ->read_msg returns -ENODATA when the connection
		 * is closed; that shouldn't count as an error.
		 */
		if (ret == -ENODATA) {
			ctrl_info(ep, "connection closed");
			break;
		}
		if (ret < 0) {
			ctrl_err(ep, "error %d retry %d", ret,
				 ep->ctrl ? ep->ctrl->kato_countdown : retry);
			break;
		}
	}
	pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
	pthread_cleanup_pop(1);

out_disconnect:
	pthread_cleanup_pop(1);

	pthread_cleanup_pop(1);

	pthread_exit(NULL);

	return NULL;
}
#endif

struct nofuse_queue *create_queue(void *id, struct nofuse_port *port)
{
	struct nofuse_queue *ep;
	int ret;

	ep = malloc(sizeof(struct nofuse_queue));
	if (!ep) {
		port->ops->destroy_connection(port, id);
		return NULL;
	}

	memset(ep, 0, sizeof(struct nofuse_queue));
	ep->qnum = uatomic_add_return(&num_queues, 1);
	ep->ops = port->ops;
	ep->port = port;
	ep->kato_interval = KATO_INTERVAL;
	ep->maxh2cdata = NVMF_MDTS_SIZE;
	ep->mdts = NVMF_MDTS_SIZE;
	ep->qid = -1;
	ep->transport.tcp.recv_state = RECV_PDU;
	INIT_LIST_NODE(&ep->node);
	INIT_LIST_HEAD(&ep->io_done_list);
	pthread_mutex_init(&ep->io_done_lock, NULL);
	ep->io_evtfd = eventfd(0, EFD_NONBLOCK);
	if (ep->io_evtfd < 0) {
		sd_err("ep %d: failed to create io eventfd", ep->qnum);
		port->ops->destroy_connection(port, id);
		goto out;
	}

	/*
	 * From here on, id's ownership passes into ops->create_queue()
	 * (tcp_create_queue() consumes and frees it unconditionally, as its
	 * very first action, before it can fail itself) -- regardless of
	 * whether start_queue() as a whole goes on to succeed or fail. A
	 * destroy_connection(port, id) call on the failure path below would
	 * be a double free of the same pointer, not a cleanup of it.
	 */
	ret = start_queue(ep, id, NVMF_SQ_DEPTH);
	if (ret) {
		sd_err("ep %d: failed to start queue", ep->qnum);
		goto out_close_evtfd;
	}

	sd_debug("ep %d queue started", ep->qnum);
	pthread_mutex_lock(&port->ep_mutex);
	list_add(&ep->node, &port->ep_list);
	pthread_mutex_unlock(&port->ep_mutex);
	return ep;
out_close_evtfd:
	close(ep->io_evtfd);
out:
	pthread_mutex_destroy(&ep->io_done_lock);
	free(ep);
	return NULL;
}

void destroy_queue(struct nofuse_queue *ep)
{
	if (ep->state == CONNECTED) {
		sd_debug("qid %u stop queue", ep->qid);
		ep->state = STOPPED;
		queue_submit_cancel(ep);
	}
	if (ep->pthread) {
		sd_debug("qid %u cancel thread", ep->qid);
		pthread_cancel(ep->pthread);
		ep->pthread = 0;
	}
}

/*
 * Ask the thread of a queue of another connection to stop.  Its state may
 * only be touched from its own thread (its io_uring might be gone already),
 * so set the flag and wake it up.  Must be called with ctrl->ctrl_mutex
 * held: disconnect_queue() removes the queue from ctrl->ep[] under it
 * before the queue and its io_evtfd are freed.
 */
static void terminate_queue(struct nofuse_queue *ep)
{
	uatomic_set_true(&ep->terminate);
	if (eventfd_write(ep->io_evtfd, 1) < 0)
		ctrl_err(ep, "eventfd_write error %d", errno);
}

/* Disconnect the I/O queues of the controller, keep the admin queue */
void disconnect_ctrl_io_queues(struct nofuse_ctrl *ctrl)
{
	int p;

	pthread_mutex_lock(&ctrl->ctrl_mutex);
	for (p = NVMF_NUM_QUEUES; p > 1; p--) {
		if (ctrl->ep[p - 1])
			terminate_queue(ctrl->ep[p - 1]);
	}
	pthread_mutex_unlock(&ctrl->ctrl_mutex);
}

/*
 * The target stops the controller: its commands quiesce from now on, see
 * disconnect_queue(), and CSTS tells why, like a real controller would:
 * the Fatal Status of a lost association, a Controller Level Reset which
 * leaves the shutdown status alone, or a completed shutdown when the
 * subsystem or the node goes away. Commands still arriving until the
 * queues are gone fail with a path error (see check_ctrl_status()).
 * Only the first reason counts. Must be called with ctrl_mutex held.
 */
static void __ctrl_stop(struct nofuse_ctrl *ctrl, enum nofuse_ctrl_stop how)
{
	if (ctrl->quiesce_start)
		return;
	ctrl->quiesce_start = clock_get_monotonic();
	ctrl->csts &= ~NVME_CSTS_RDY;
	switch (how) {
	case CTRL_STOP_FATAL:
		/* not after the host shut it down or disabled it itself */
		if (!(ctrl->csts & NVME_CSTS_SHST_MASK) &&
		    (ctrl->cc & NVME_CC_ENABLE))
			ctrl->csts |= NVME_CSTS_CFS;
		break;
	case CTRL_STOP_RESET:
		break;
	case CTRL_STOP_SHUTDOWN:
		ctrl->csts &= ~NVME_CSTS_SHST_MASK;
		ctrl->csts |= NVME_CSTS_SHST_CMPLT;
		break;
	case CTRL_STOP_SUBSYS_RESET:
		ctrl->csts |= NVME_CSTS_NSSRO;
		break;
	}
	sd_debug("ctrl %u: stopped (%s), csts %"PRIx64, ctrl->cntlid,
		 how == CTRL_STOP_FATAL ? "fatal" :
		 how == CTRL_STOP_RESET ? "reset" :
		 how == CTRL_STOP_SHUTDOWN ? "shutdown" : "subsystem reset",
		 ctrl->csts);
}

void ctrl_stop(struct nofuse_ctrl *ctrl, enum nofuse_ctrl_stop how)
{
	pthread_mutex_lock(&ctrl->ctrl_mutex);
	__ctrl_stop(ctrl, how);
	pthread_mutex_unlock(&ctrl->ctrl_mutex);
}

/* Disconnect all queues of the controller; it goes away with the last one */
void disconnect_ctrl_queues(struct nofuse_ctrl *ctrl,
			    enum nofuse_ctrl_stop how)
{
	int p;

	pthread_mutex_lock(&ctrl->ctrl_mutex);
	__ctrl_stop(ctrl, how);
	for (p = 0; p < NVMF_NUM_QUEUES; p++) {
		if (ctrl->ep[p])
			terminate_queue(ctrl->ep[p]);
	}
	pthread_mutex_unlock(&ctrl->ctrl_mutex);
}

/* Disconnect all controllers of a subsystem, which is removed or reset */
void disconnect_subsys_ctrls(struct nofuse_subsystem *subsys,
			     enum nofuse_ctrl_stop how)
{
	struct nofuse_ctrl *ctrl;

	sd_mutex_lock(&subsys->cntlid_mutex);
	list_for_each_entry(ctrl, &subsys->ctrl_list, node)
		disconnect_ctrl_queues(ctrl, how);
	sd_mutex_unlock(&subsys->cntlid_mutex);
}

void terminate_stale_ctrls(struct nofuse_subsystem *subsys,
			   uint16_t cntlid_min, uint16_t cntlid_max)
{
	struct nofuse_ctrl *ctrl;

	if (cntlid_min > cntlid_max)
		return;
	sd_mutex_lock(&subsys->cntlid_mutex);
	/*
	 * Disconnecting stale controllers is only needed when a bound is
	 * narrowing; but the new bound must be stored unconditionally, or
	 * an initial registration (subsys->cntlid_min/cntlid_max still
	 * zero) or a widening update (more zones go away) would leave the
	 * allocator stuck on the previous, possibly empty, range.
	 */
	if (cntlid_min > subsys->cntlid_min) {
		list_for_each_entry(ctrl, &subsys->ctrl_list, node) {
			if (subsys != ctrl->subsys)
				continue;
			if (ctrl->cntlid < cntlid_min)
				disconnect_ctrl_io_queues(ctrl);
		}
	}
	subsys->cntlid_min = cntlid_min;
	if (cntlid_max < subsys->cntlid_max) {
		list_for_each_entry(ctrl, &subsys->ctrl_list, node) {
			if (subsys != ctrl->subsys)
				continue;
			if (ctrl->cntlid > cntlid_max)
				disconnect_ctrl_io_queues(ctrl);
		}
	}
	subsys->cntlid_max = cntlid_max;
	sd_mutex_unlock(&subsys->cntlid_mutex);
}

/*
 * Must be called with ctrl->ctrl_mutex held: disconnect_queue() clears
 * ctrl->ep[] under it, and a controller stays on the ctrl_list of its
 * subsystem until its last queue is gone, so its admin queue might be
 * gone already.
 */
static void _raise_aen(struct nofuse_ctrl *ctrl, int level)
{
	struct nofuse_queue *ep = ctrl->ep[0];
	const char *aen_type = NULL;

	if (!ep)
		return;

	switch (level) {
	case NVME_AER_NOTICE_NS_CHANGED:
		if (!(ctrl->aen_masked & NVME_AEN_CFG_NS_ATTR)) {
			ctrl->aen_pending |= NVME_AEN_CFG_NS_ATTR;
		}
		aen_type = "ns_changed";
		break;
	case NVME_AER_NOTICE_ANA:
		if (!(ctrl->aen_masked & NVME_AEN_CFG_NS_ATTR)) {
			ctrl->aen_pending |= NVME_AEN_CFG_ANA_CHANGE;
		}
		aen_type = "ana";
		break;
	case NVME_AER_NOTICE_DISC_CHANGED:
		if (!(ctrl->aen_masked & NVME_AEN_CFG_DISC_CHANGE)) {
			ctrl->aen_pending |= NVME_AEN_CFG_DISC_CHANGE;
		}
		aen_type = "discovery changed";
		break;
	case NOFUSE_AER_RESV:
		if (!(ctrl->aen_masked & NOFUSE_AEN_RESV))
			ctrl->aen_pending |= NOFUSE_AEN_RESV;
		aen_type = "reservation log";
		break;
	default:
		return;
	}
	/*
	 * Not aen_pending(ep): ep->aen_submitted belongs to the thread of
	 * ep.  Always wake it; it doesn't queue a second NOP for an AEN.
	 */
	if (ctrl->aen_pending & ~ctrl->aen_masked) {
		sd_debug("subsys %s ctrl %d type %s pending %#x masked %#x",
			 ctrl->subsys->nqn, ctrl->cntlid,
			 aen_type, ctrl->aen_pending, ctrl->aen_masked);
		/*
		 * ep belongs to a different connection than the one
		 * running this thread; its state (send_pdu, fd, ...)
		 * may only be touched from ep->pthread. Wake that
		 * thread via io_evtfd instead of submitting the AEN
		 * here, so it delivers it itself.
		 */
		eventfd_write(ep->io_evtfd, 1);
	}
}

void raise_aen(const char *subsysnqn, uint16_t cntlid, int level)
{
	struct nofuse_subsystem *subsys =
		lookup_subsystem_by_nqn(subsysnqn);
	struct nofuse_ctrl *ctrl;

	if (!subsys)
		return;
	sd_mutex_lock(&subsys->cntlid_mutex);
	list_for_each_entry(ctrl, &subsys->ctrl_list, node) {
		if (!subsysnqn || strcmp(subsysnqn, subsys->nqn))
			continue;
		if (ctrl->cntlid != cntlid)
			continue;
		pthread_mutex_lock(&ctrl->ctrl_mutex);
		_raise_aen(ctrl, level);
		pthread_mutex_unlock(&ctrl->ctrl_mutex);
		break;
	}
	sd_mutex_unlock(&subsys->cntlid_mutex);
	put_subsystem(subsys);
}

void raise_ns_changed_aen(struct nofuse_subsystem *subsys, uint32_t nsid)
{
	struct nofuse_ctrl *ctrl;

	sd_mutex_lock(&subsys->cntlid_mutex);
	list_for_each_entry(ctrl, &subsys->ctrl_list, node) {
		int i = 0;

		pthread_mutex_lock(&ctrl->ctrl_mutex);
		while (i < 1024 && ctrl->ns_changed_log[i] != 0)
			i++;
		if (i < 1024) {
			ctrl->ns_changed_log[i] = nsid;
		} else {
			memset(ctrl->ns_changed_log, 0,
			       sizeof(uint32_t) * 1024);
			memset(ctrl->ns_changed_log, 0xff,
			       sizeof(uint32_t));
		}
		_raise_aen(ctrl, NVME_AER_NOTICE_NS_CHANGED);
		pthread_mutex_unlock(&ctrl->ctrl_mutex);
	}
	sd_mutex_unlock(&subsys->cntlid_mutex);
}

void raise_disc_changed_aen(struct nofuse_subsystem *subsys)
{
	struct nofuse_ctrl *ctrl;

	sd_mutex_lock(&subsys->cntlid_mutex);
	list_for_each_entry(ctrl, &subsys->ctrl_list, node) {
		pthread_mutex_lock(&ctrl->ctrl_mutex);
		_raise_aen(ctrl, NVME_AER_NOTICE_DISC_CHANGED);
		pthread_mutex_unlock(&ctrl->ctrl_mutex);
	}
	sd_mutex_unlock(&subsys->cntlid_mutex);
}

/* Must be called with ctrl->ctrl_mutex held, like the kernel target */
static void add_resv_log(struct nofuse_ctrl *ctrl, uint8_t type,
			 uint32_t nsid)
{
	struct nvme_pr_log *log;

	if (++ctrl->resv_log_count == 0)
		ctrl->resv_log_count = 1;
	if (ctrl->resv_log_nr == NOFUSE_RESV_LOG_SIZE) {
		sd_info("ctrl %d: reservation log entry lost, type %u nsid %u",
			ctrl->cntlid, type, nsid);
		ctrl->resv_log_lost++;
		return;
	}
	log = &ctrl->resv_log[(ctrl->resv_log_head + ctrl->resv_log_nr) %
			      NOFUSE_RESV_LOG_SIZE];
	memset(log, 0, sizeof(*log));
	log->count = htole64(ctrl->resv_log_count);
	log->type = type;
	log->nsid = htole32(nsid);
	ctrl->resv_log_nr++;
}

/*
 * Return the oldest entry of the Reservation Notification log page of
 * 'ctrl' in 'log', and remove it, or an empty one.  Its count tells the
 * host how many entries got lost before it, like on a kernel target.
 */
int read_resv_log(struct nofuse_ctrl *ctrl, struct nvme_pr_log *log)
{
	uint64_t count, next, lost;

	memset(log, 0, sizeof(*log));
	pthread_mutex_lock(&ctrl->ctrl_mutex);
	if (ctrl->resv_log_nr) {
		*log = ctrl->resv_log[ctrl->resv_log_head];
		ctrl->resv_log_head = (ctrl->resv_log_head + 1) %
			NOFUSE_RESV_LOG_SIZE;
		ctrl->resv_log_nr--;
		count = le64toh(log->count);
		if (ctrl->resv_log_nr) {
			next = le64toh(ctrl->resv_log[ctrl->resv_log_head].count);
			if (next > count)
				lost = next - count - 1;
			else
				lost = UINT64_MAX - count + next - 1;
		} else
			lost = ctrl->resv_log_lost;
		log->count = htole64(count + lost ? count + lost : 1);
		ctrl->resv_log_lost -= lost;
		log->nr_pages = MIN(ctrl->resv_log_nr, 255);
	}
	/* reading the log page re-enables the AEN */
	ctrl->aen_masked &= ~NOFUSE_AEN_RESV;
	pthread_mutex_unlock(&ctrl->ctrl_mutex);
	return sizeof(*log);
}

/*
 * Notify the controllers of the hosts in 'ev' of a change of the
 * reservation of namespace 'nsid' of 'subsys', unless they masked the
 * notification (see sheep/resv.c)
 */
void raise_resv_aen(struct nofuse_subsystem *subsys, uint32_t nsid,
		    const struct resv_events *ev)
{
	struct nofuse_ctrl *ctrl;

	sd_mutex_lock(&subsys->cntlid_mutex);
	list_for_each_entry(ctrl, &subsys->ctrl_list, node) {
		pthread_mutex_lock(&ctrl->ctrl_mutex);
		for (int i = 0; i < ev->nr; i++) {
			if (memcmp(ctrl->hostid, ev->ev[i].hostid,
				   sizeof(ctrl->hostid)))
				continue;
			if (nsid <= MAX_NSID &&
			    ctrl->resv_mask[nsid - 1] & (1 << ev->ev[i].type))
				continue;
			sd_debug("subsys %s ctrl %d nsid %u reservation "
				 "notification %u", subsys->nqn, ctrl->cntlid,
				 nsid, ev->ev[i].type);
			add_resv_log(ctrl, ev->ev[i].type, nsid);
			_raise_aen(ctrl, NOFUSE_AER_RESV);
		}
		pthread_mutex_unlock(&ctrl->ctrl_mutex);
	}
	sd_mutex_unlock(&subsys->cntlid_mutex);
}

void raise_ana_changed_aen(struct nofuse_subsystem *subsys)
{
	struct nofuse_ctrl *ctrl;

	sd_mutex_lock(&subsys->cntlid_mutex);
	list_for_each_entry(ctrl, &subsys->ctrl_list, node) {
		pthread_mutex_lock(&ctrl->ctrl_mutex);
		_raise_aen(ctrl, NVME_AER_NOTICE_ANA);
		pthread_mutex_unlock(&ctrl->ctrl_mutex);
	}
	sd_mutex_unlock(&subsys->cntlid_mutex);
}
