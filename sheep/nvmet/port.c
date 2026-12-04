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

static void *run_port(void *arg);

struct nofuse_port *add_port(unsigned int id, uint8_t transport,
			     const char *tsas, const char *traddr,
			     int trsvcid, int tls_keyring)
{
	struct nofuse_port *port;
	uint8_t adrfam = NVMF_ADDR_FAMILY_IP4;

	port = malloc(sizeof(*port));
	if (!port)
		return NULL;
	memset(port, 0, sizeof(*port));
	port->transport.tcp.listenfd = -1;
	port->portid = id;
	if (traddr && !strchr(traddr, '.'))
		adrfam = NVMF_ADDR_FAMILY_IP6;
	port->disc.adrfam = adrfam;
	port->disc.trtype = transport;
	strcpy(port->disc.traddr, traddr);
	snprintf(port->disc.trsvcid, sizeof(port->disc.trsvcid),
		 "%u", trsvcid);
	port->disc.portid = id;

	if (tls_keyring)
		port->transport.tcp.tls = true;

	pthread_mutex_init(&port->ep_mutex, NULL);
	INIT_LIST_HEAD(&port->ep_list);
	INIT_LIST_NODE(&port->node);
	sd_mutex_lock(&port_list_mutex);
	list_add_tail(&port->node, &port_list);
	sd_mutex_unlock(&port_list_mutex);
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
	sd_mutex_lock(&port_list_mutex);
	list_del(&port->node);
	sd_mutex_unlock(&port_list_mutex);
	free(port);
	return 0;
}

static int start_listener(struct nofuse_port *port)
{
	int ret;

	if (port->disc.trtype == NVMF_TRTYPE_RDMA) {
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

	while (uatomic_read(&stopped) < 2) {
		ret = port->ops->wait_for_connection(port, &id);
		if (uatomic_read(&stopped) > 1) {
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
