/* SPDX-License-Identifier: DUAL GPL-2.0/BSD */
/*
 * interface.c
 * Interface handling for NVMe-over-TCP userspace daemon.
 *
 * Copyright (c) 2021 Hannes Reinecke <hare@suse.de>
 */
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#include "sheep.h"
#include "nofuse.h"
#include "ops.h"

LIST_HEAD(port_list);
static struct sd_mutex port_list_mutex = SD_MUTEX_INITIALIZER;
LIST_HEAD(disc_port_list);
static struct sd_mutex disc_port_list_mutex = SD_MUTEX_INITIALIZER;

static void *run_port(void *arg);

/* subsystem reachable through a port */
struct port_subsys {
	struct list_node node;
	uint32_t subsys_id;
};

struct nofuse_disc_port *lookup_disc_port(unsigned int portid)
{
	struct nofuse_disc_port *disc_port = NULL, *d;

	sd_mutex_lock(&disc_port_list_mutex);
	list_for_each_entry(d, &disc_port_list, node) {
		if (d->portid == portid) {
			disc_port = d;
			break;
		}
	}
	sd_mutex_unlock(&disc_port_list_mutex);
	return disc_port;
}

static struct nofuse_disc_port *_disc_port_lookup(const char *transport,
		const char *traddr, const char *adrfam, unsigned int trsvcid)
{
	struct nofuse_disc_port *disc_port = NULL, *d;
	char t[NVMF_TRSVCID_SIZE];

	snprintf(t, sizeof(t), "%u", trsvcid);
	list_for_each_entry(d, &disc_port_list, node) {
		if (!strcmp(d->trtype, transport) &&
		    !strcmp(d->traddr, traddr) &&
		    !strcmp(d->adrfam, adrfam) &&
		    !strcmp(d->trsvcid, t)) {
			disc_port = d;
			break;
		}
	}
	return disc_port;
}

struct nofuse_disc_port *add_disc_port(uint16_t portid,
		const char *transport, const char *traddr,
		const char *adrfam, unsigned int trsvcid, const char *tsas)
{
	struct nofuse_disc_port *disc_port;

	sd_mutex_lock(&disc_port_list_mutex);
	disc_port = _disc_port_lookup(transport, traddr, adrfam, trsvcid);
	if (!disc_port) {
		disc_port = xzalloc(sizeof(*disc_port));
		if (!disc_port)
			goto out_unlock;
		INIT_LIST_HEAD(&disc_port->subsys_list);
		strcpy(disc_port->trtype, transport);
		strcpy(disc_port->traddr, traddr);
		strcpy(disc_port->adrfam, adrfam);
		snprintf(disc_port->trsvcid, sizeof(disc_port->trsvcid),
			"%u", trsvcid);
		if (tsas)
			strcpy(disc_port->tsas, tsas);
		disc_port->portid = portid;
		list_add_tail(&disc_port->node, &disc_port_list);
	} else
		sd_assert(disc_port->portid == portid);
out_unlock:
	sd_mutex_unlock(&disc_port_list_mutex);
	return disc_port;
}

void del_disc_port(struct nofuse_disc_port *disc_port)
{
	struct port_subsys *ps, *_ps;

	if (!disc_port)
		return;
	sd_mutex_lock(&disc_port_list_mutex);
	list_del(&disc_port->node);
	sd_mutex_unlock(&disc_port_list_mutex);
	list_for_each_entry_safe(ps, _ps, &disc_port->subsys_list, node) {
		list_del(&ps->node);
		free(ps);
	}
	free(disc_port);
}

int port_add_subsys(struct nofuse_disc_port *port, uint32_t subsys_id)
{
	struct port_subsys *ps;

	if (!port)
		return -ENODEV;
	list_for_each_entry(ps, &port->subsys_list, node) {
		if (ps->subsys_id == subsys_id)
			return 0;
	}
	ps = xzalloc(sizeof(*ps));
	if (!ps)
		return -ENOMEM;
	ps->subsys_id = subsys_id;
	INIT_LIST_NODE(&ps->node);
	list_add_tail(&ps->node, &port->subsys_list);
	return 0;
}

void port_del_subsys(struct nofuse_disc_port *port, uint32_t subsys_id)
{
	 struct port_subsys *ps, *_ps;

	 list_for_each_entry_safe(ps, _ps, &port->subsys_list, node) {
		 if (ps->subsys_id == subsys_id) {
			 list_del(&ps->node);
			 free(ps);
			 break;
		 }
	 }
}

struct nofuse_port *add_port(unsigned int id, const char *transport,
			     const char *tsas, const char *traddr,
			     int trsvcid, int tls_keyring)
{
	struct nofuse_port *port;
	const char *adrfam = "ipv4";
	const char *treq = "required";

	port = malloc(sizeof(*port));
	if (!port)
		return NULL;
	memset(port, 0, sizeof(*port));
	INIT_LIST_HEAD(&port->disc.subsys_list);
	port->transport.tcp.listenfd = -1;
	port->portid = id;
	if (traddr && !strchr(traddr, '.'))
		adrfam = "ipv6";
	strcpy(port->disc.adrfam, adrfam);
	strcpy(port->disc.trtype, transport);
	strcpy(port->disc.traddr, traddr);
	snprintf(port->disc.trsvcid, sizeof(port->disc.trsvcid),
		 "%u", trsvcid);
	port->disc.portid = id;

	if (tls_keyring) {
		if (!tsas) {
			treq = "not required";
			tsas = "tls1.3";
		}
	} else if (!strcmp(transport, "tcp"))
		tsas = NULL;
	else
		treq = NULL;

	if (tsas) {
		strcpy(port->disc.tsas, tsas);
		if (!strcmp(transport, "tcp"))
			port->transport.tcp.tls = true;
	}
	if (treq) {
		strcpy(port->disc.treq, treq);
	}

	pthread_mutex_init(&port->ep_mutex, NULL);
	INIT_LIST_HEAD(&port->ep_list);
	INIT_LIST_NODE(&port->node);
	sd_mutex_lock(&port_list_mutex);
	list_add_tail(&port->node, &port_list);
	sd_mutex_unlock(&port_list_mutex);
	sd_mutex_lock(&disc_port_list_mutex);
	list_add_tail(&port->disc.node, &disc_port_list);
	sd_mutex_unlock(&disc_port_list_mutex);
	port_info(port, "created");

	return port;
}

int start_port(struct nofuse_port *port)
{
	pthread_attr_t pthread_attr;
	int ret;

	if (port->pthread)
		return 0;

	port_info(port, "starting");
	pthread_attr_init(&pthread_attr);
	ret = pthread_create(&port->pthread, &pthread_attr,
			     run_port, port);
	if (ret) {
		port->pthread = 0;
		port_err(port, "failed to start port thread");
		ret = -ret;
	}
	pthread_attr_destroy(&pthread_attr);

	return ret;
}

int stop_port(struct nofuse_port *port)
{
	struct nofuse_queue *ep, *_ep;
	pthread_t *tids = NULL;
	int ntids = 0, i;

	port_info(port, "stop pthread %ld", port->pthread);
	if (port->pthread) {
		pthread_cancel(port->pthread);
		pthread_join(port->pthread, NULL);
		port->pthread = 0;
	}

	pthread_mutex_lock(&port->ep_mutex);
	list_for_each_entry_safe(ep, _ep, &port->ep_list, node) {
		if (ep->pthread) {
			pthread_t *tmp = realloc(tids,
						 (ntids + 1) * sizeof(*tids));
			if (tmp) {
				tids = tmp;
				tids[ntids++] = ep->pthread;
			}
		}
		destroy_queue(ep);
	}
	pthread_mutex_unlock(&port->ep_mutex);

	/*
	 * destroy_queue() only requests cancellation; the cancelled
	 * thread's own cleanup (disconnect_queue(), then freeing 'ep'
	 * itself via pop_free()) still runs asynchronously on its own
	 * thread. Wait for it here -- with ep_mutex already released,
	 * since pop_free() needs to take that same mutex to unlink 'ep'
	 * -- so the caller (nofuse_main(), about to call del_port()) never
	 * races with a queue thread still using the port.
	 */
	for (i = 0; i < ntids; i++)
		pthread_join(tids[i], NULL);
	free(tids);

	return 0;
}

int del_port(struct nofuse_port *port)
{
	port_info(port, "deleting");
	if (port->pthread) {
		port_err(port, "port still running");
		return -EBUSY;
	}
	pthread_mutex_destroy(&port->ep_mutex);
	sd_mutex_lock(&disc_port_list_mutex);
	list_del(&port->disc.node);
	sd_mutex_unlock(&disc_port_list_mutex);
	sd_mutex_lock(&port_list_mutex);
	list_del(&port->node);
	sd_mutex_unlock(&port_list_mutex);
	free(port);
	return 0;
}

static int start_listener(struct nofuse_port *port)
{
	int ret;

	if (!strcmp(port->disc.trtype, "rdma")) {
#ifdef HAVE_RDMA
		port->ops = rdma_register_ops();
#else
		port_err(port, "rdma support disabled");
		return -EINVAL;
#endif
	} else
		port->ops = tcp_register_ops();

	if (!port->ops)
		return -EINVAL;

#ifdef HAVE_IO_URING
	port->thread_func = uring_queue_thread;
#else
	port->thread_func = epoll_queue_thread;
#endif

	ret = port->ops->init_listener(port);
	if (ret < 0) {
		port_err(port, "init_listener failed with %d", ret);
		return ret;
	}
	return 0;
}

static void pop_listener(void *arg)
{
	struct nofuse_port *port = arg;

	port_info(port, "destroy_listener");
	port->ops->destroy_listener(port);
}

static void *run_port(void *arg)
{
	struct nofuse_port *port = arg;
	struct nofuse_queue *ep;
	sigset_t set;
	void *id = NULL;
	pthread_attr_t pthread_attr;
	int ret;

	sigemptyset(&set);
	sigaddset(&set, SIGPIPE);
	sigaddset(&set, SIGTERM);
	pthread_sigmask(SIG_BLOCK, &set, NULL);

	ret = start_listener(port);
	if (ret) {
		port_err(port, "failed to start listener, error %d", ret);
		pthread_exit(NULL);
		return NULL;
	}

	pthread_cleanup_push(pop_listener, port);

	while (!stopped) {
		ret = port->ops->wait_for_connection(port, &id);
		if (stopped) {
			if (!ret)
				port->ops->destroy_connection(port, id);
			break;
		}

		if (ret < 0) {
			if (ret == -ESHUTDOWN)
				break;
			if (ret != -EAGAIN)
				port_err(port,
					 "wait for connection failed, error %d",
					 ret);

			continue;
		}
		ep = create_queue(id, port);
		if (!ep) {
			/*
			 * create_queue() itself already disposed of id on
			 * every failure path it can take, including handing
			 * ownership into ops->create_queue() once it gets
			 * that far -- destroy_connection() here would double
			 * free whatever id pointed at.
			 */
			continue;
		}

		pthread_attr_init(&pthread_attr);
		pthread_attr_setdetachstate(&pthread_attr,
					    PTHREAD_CREATE_DETACHED);

		ret = pthread_create(&ep->pthread, &pthread_attr,
				     port->thread_func, ep);
		if (ret) {
			ep->pthread = 0;
			port_err(port, "pthread_create failed with %d", ret);
			destroy_queue(ep);
		}
		pthread_attr_destroy(&pthread_attr);
	}

	pthread_cleanup_pop(1);
	pthread_exit(NULL);
	return NULL;
}

static void format_disc_entry(struct nvmf_disc_rsp_page_entry *entry,
			      struct nofuse_disc_port *port,
			      struct nofuse_subsystem *subsys)
{
	memset(entry, 0, sizeof(*entry));
	entry->cntlid = (uint16_t)NVME_CNTLID_DYNAMIC;
	entry->asqsz = htole16(NVMF_AQ_DEPTH);
	entry->subtype = subsys->type;
	entry->portid = htole16(port->portid);
	strncpy(entry->subnqn, subsys->nqn, sizeof(entry->subnqn));
	strncpy(entry->traddr, port->traddr, sizeof(entry->traddr));
	strncpy(entry->trsvcid, port->trsvcid, sizeof(entry->trsvcid));

	if (!strcmp(port->trtype, "tcp"))
		entry->trtype = NVMF_TRTYPE_TCP;
	else if (!strcmp(port->trtype, "fc"))
		entry->trtype = NVMF_TRTYPE_FC;
	else if (!strcmp(port->trtype, "rdma"))
		entry->trtype = NVMF_TRTYPE_RDMA;
	else
		entry->trtype = NVMF_TRTYPE_LOOP;

	if (!strcmp(port->adrfam, ADRFAM_STR_IPV4))
		entry->adrfam = NVMF_ADDR_FAMILY_IP4;
	else if (!strcmp(port->adrfam, ADRFAM_STR_IPV6))
		entry->adrfam = NVMF_ADDR_FAMILY_IP6;
	else if (!strcmp(port->adrfam, ADRFAM_STR_FC))
		entry->adrfam = NVMF_ADDR_FAMILY_FC;
	else if (!strcmp(port->adrfam, ADRFAM_STR_IB))
		entry->adrfam = NVMF_ADDR_FAMILY_IB;
	else if (!strcmp(port->adrfam, ADRFAM_STR_PCI))
		entry->adrfam = NVMF_ADDR_FAMILY_PCI;
	else
		entry->adrfam = NVMF_ADDR_FAMILY_LOOP;

	entry->treq = NVMF_TREQ_NOT_SPECIFIED;
	if (!strcmp(port->treq, "required"))
		entry->treq = NVMF_TREQ_REQUIRED;
	else if (!strcmp(port->treq, "not required"))
		entry->treq = NVMF_TREQ_NOT_REQUIRED;

	entry->tsas.tcp.sectype = NVMF_TCP_SECTYPE_NONE;
	if (!strcmp(port->tsas, "tls1.3"))
		entry->tsas.tcp.sectype = NVMF_TCP_SECTYPE_TLS13;

	if (entry->trtype == NVMF_TRTYPE_LOOP)
		entry->adrfam = NVMF_ADDR_FAMILY_LOOP;
	if (entry->trtype == NVMF_TRTYPE_FC)
		entry->adrfam = NVMF_ADDR_FAMILY_FC;
	if (entry->trtype == NVMF_TRTYPE_RDMA) {
		entry->adrfam = NVMF_ADDR_FAMILY_IP4;
		entry->tsas.rdma.qptype = NVMF_RDMA_QPTYPE_CONNECTED;
		entry->tsas.rdma.prtype = NVMF_RDMA_PRTYPE_ROCEV2;
		entry->tsas.rdma.cms = NVMF_RDMA_CMS_RDMA_CM;
		entry->tsas.rdma.pkey = 0;
	}
	if (entry->trtype == NVMF_TRTYPE_TCP &&
	    (entry->adrfam != NVMF_ADDR_FAMILY_IP4 &&
	     entry->adrfam != NVMF_ADDR_FAMILY_IP6)) {
		if (strchr(entry->traddr, ':'))
			entry->adrfam = NVMF_ADDR_FAMILY_IP6;
		else
			entry->adrfam = NVMF_ADDR_FAMILY_IP4;
	}
}

/*
 * Discovery log entries for 'hostnqn': every port's subsys_list entry
 * whose subsystem still exists and permits this host
 * (subsys_host_allowed()), formatted directly from the in-memory
 * port/subsystem data.
 *
 * Call this twice, like any log-entries helper: once with log == NULL to
 * get the required length, once with a real buffer of that length.
 */
size_t format_host_disc_log(const char *hostnqn, uint8_t *log, size_t log_len)
{
	struct nofuse_disc_port *port;
	size_t cur = 0;

	sd_mutex_lock(&disc_port_list_mutex);
	list_for_each_entry(port, &disc_port_list, node) {
		struct port_subsys *ps;

		list_for_each_entry(ps, &port->subsys_list, node) {
			struct nofuse_subsystem *subsys =
				lookup_subsystem_by_id(ps->subsys_id);
			int n;
			bool found = false;

			if (!subsys)
				continue;
			n = nofuse_check_allowed_hosts(subsys, hostnqn, &found);
			if (!n || !found)
				continue;
			if (log && cur < log_len) {
				struct nvmf_disc_rsp_page_entry *entry =
					(struct nvmf_disc_rsp_page_entry *)
					(log + cur);
				format_disc_entry(entry, port, subsys);
			}
			cur += sizeof(struct nvmf_disc_rsp_page_entry);
		}
	}
	sd_mutex_unlock(&disc_port_list_mutex);
	return cur;
}
