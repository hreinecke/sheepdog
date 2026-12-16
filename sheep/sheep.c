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

#include <sys/resource.h>
#include <malloc.h>

#include "sheep_priv.h"
#include "trace/trace.h"
#include "option.h"

#ifdef HAVE_SYSTEMD
#include <systemd/sd-daemon.h>
#endif

#ifdef HAVE_NVMET
extern int nofuse_init(void);
extern void nofuse_exit(void);
#endif

#define EPOLL_SIZE 4096
#define DEFAULT_OBJECT_DIR "/tmp"
#define LOG_FILE_NAME "sheep.log"

LIST_HEAD(cluster_drivers);
static const char program_name[] = "sheep";

static const char bind_help[] =
"Example:\n\t$ sheep -b 192.168.1.1 ...\n"
"This tries to teach sheep listen to NIC of 192.168.1.1.\n"
"\nExample:\n\t$ sheep -b 0.0.0.0 ...\n"
"This tries to teach sheep listen to all the NICs available. It can be useful\n"
"when you want sheep to response dog without specified address and port.\n";

#ifdef HAVE_RDMA
static const char rdma_help[] =
"Example:\n\t$ sheep -I ...\n"
"This makes sheep also accept IO requests over RDMA, on the same address\n"
"and port as the TCP listener. Peers use RDMA to transfer data to this node.\n";
#endif

#ifdef HAVE_NVMET
static const char nvme_help[] =
"Available arguments:\n"
"\ttransport=: transport type (tcp or rdma)\n"
"\ttraddr=: transport address (default: 127.0.0.1)\n"
"\ttrsvcid=: transport service ID (default: 4420)\n"
"\ttsas=: transport mode (tcp: tls; rdma: roce, rocev2, iwarp, ib)\n"
"Example:\n\t$ sheep -i transport=tcp,traddr=192.168.1.1,trsvcid=4420 ...\n"
"This makes sheep export its VDIs as NVMe namespaces on the given port.\n";
#endif

static const char journal_help[] =
"Available arguments:\n"
"\tsize=: size of the journal in megabyes\n"
"\tdir=: path to the location of the journal (default: $STORE)\n"
"\tskip: if specified, skip the recovery at startup\n"
"\nExample:\n\t$ sheep -j dir=/journal,size=1G\n"
"This tries to use /journal as the journal storage of the size 1G\n";

#ifdef HAVE_HTTP
static const char http_help[] =
"Available arguments:\n"
"\thost=: specify a host to communicate with http server (default: localhost)\n"
"\tport=: specify a port to communicate with http server (default: 8000)\n"
"\tbuffer=: specify buffer size for http request (default: 32M)\n"
"\tprefix=: specify the common prefix of the API paths (default: sheepdog)\n"
"\tswift: enable swift API, below /<prefix>/v1\n"
"\ts3: enable S3 API, below /<prefix>/s3\n"
"\tapi: enable the read-only admin API, below /<prefix>/api\n"
"Example:\n\t$ sheep -r host=localhost,port=7001,buffer=64M,swift ...\n"
"This tries to enable Swift API and use localhost:7001 to\n"
"communicate with http server, using 64MB buffer.\n";
#endif

static const char myaddr_help[] =
"Example:\n\t$ sheep -y 192.168.1.1 ...\n"
"This tries to tell other nodes through what address they can talk to this\n"
"sheep.\n";

static const char zone_help[] =
"Example:\n\t$ sheep -z 1 ...\n"
"This tries to set the zone ID of this sheep to 1 and sheepdog won't store\n"
"more than one copy of any object into this same zone\n";

static const char cluster_help[] =
"Available arguments:\n"
"\tlocal: use local driver\n"
"\tcorosync: use corosync driver\n"
"\tzookeeper: use zookeeper driver, need extra arguments\n"
"\n\tzookeeper arguments: connection-string,timeout=value (default as 3000)\n"
"\n\tetcd: use etcd driver, need extra arguments\n"
"\n\tetcd arguments: connection-string,timeout=value (default as 3000)\n"
"\nExample:\n\t"
"$ sheep -c zookeeper:IP1:PORT1,IP2:PORT2,IP3:PORT3[/cluster_id][,timeout=1000] ...\n"
"This tries to use 3 node zookeeper cluster, which can be reached by\n"
"IP1:PORT1, IP2:PORT2, IP3:PORT3 to manage membership and broadcast message\n"
"and set the timeout of node heartbeat as 1000 milliseconds.\n"
"cluster_id is used to identify which cluster it belongs to,\n"
"if not set, /sheepdog is used internally as default.\n";

static const char log_help[] =
"Example:\n\t$ sheep -l dir=/var/log/,level=debug,format=server ...\n"
"Available arguments:\n"
"\tdir=: path to the location of sheep.log\n"
"\tlevel=: log level of sheep.log\n"
"\tformat=: log format type\n"
"\tdst=: log destination type\n\n"
"if dir is not specified, use metastore directory\n\n"
"Available log levels:\n"
"  Level      Description\n"
"  emerg      system has failed and is unusable\n"
"  alert      action must be taken immediately\n"
"  crit       critical conditions\n"
"  err        error conditions\n"
"  warning    warning conditions\n"
"  notice     normal but significant conditions\n"
"  info       informational notices\n"
"  debug      debugging messages\n"
"default log level is info\n\n"
"Available log format:\n"
"  FormatType      Description\n"
"  default         raw format\n"
"  server          raw format with timestamp\n"
"  json            json format\n\n"
"Available log destination:\n"
"  DestinationType    Description\n"
"  default            dedicated file in a directory used by sheep\n"
"  syslog             syslog of the system\n"
"  stdout             standard output\n";

static const char recovery_help[] =
"Available arguments:\n"
"\tmax=: object recovery process maximum count of each interval\n"
"\tinterval=: object recovery interval time (millisec)\n"
"Example:\n\t$ sheep -R max=50,interval=1000 ...\n";

#ifdef HAVE_NET_TLS
static const char tls_help[] =
"Example:\n\t$ sheep -t ca=/etc/sheepdog/ca.pem,cert=/etc/sheepdog/node.pem,"
"key=/etc/sheepdog/node.key ...\n"
"Available arguments:\n"
"\tca=: PEM CA certificate(s) peer certificates must chain to\n"
"\tcert=: PEM certificate (chain) of this sheep\n"
"\tkey=: PEM private key of this sheep\n\n"
"Encrypts the sheep protocol on the TCP port, both for accepted\n"
"connections and for connections to other sheep, with mutually\n"
"authenticated TLS 1.3.  Every sheep and every client (dog) of the cluster\n"
"needs a certificate signed by the CA; as sheep act both as TLS server and\n"
"client, an extended key usage must allow both serverAuth and clientAuth.\n"
"Host names are not checked.  The unix domain socket stays plaintext.\n\n"
"The files can also be given with SHEEP_TLS_CA, SHEEP_TLS_CERT and\n"
"SHEEP_TLS_KEY; this option overrides them.\n";
#endif

static const char vnodes_help[] =
"Example:\n\t$ sheep -V 128\n"
"\tset number of vnodes\n";

#define __stringify_1(x) #x
#define __stringify(x) __stringify_1(x)

static struct sd_option sheep_options[] = {
	{'b', "bindaddr", true, "specify IP address of interface to listen on",
	 bind_help},
	{'c', "cluster", true,
	 "specify the cluster driver (default: "DEFAULT_CLUSTER_DRIVER")",
	 cluster_help},
	{'C', "store-cache", true, "specify the maximum number of objects the "
	 "store keeps open, 0 for no limit (default: "
	 __stringify(DEFAULT_MAX_STORE_CACHE) ")"},
	{'D', "directio", false, "use direct IO for backend store"},
	{'f', "foreground", false, "make the program run in foreground"},
	{'g', "gateway", false, "make the program run as a gateway mode"},
	{'h', "help", false, "display this help and exit"},
#ifdef HAVE_NVMET
	{'i', "nvme", true, "export VDIs via NVMe on the given port "
	 "(default: disabled)", nvme_help},
#endif
#ifdef HAVE_RDMA
	{'I', "rdma", false, "also accept IO requests over RDMA "
	 "(default: disabled)", rdma_help},
#endif
	{'j', "journal", true, "use journal file to log all the write "
	 "operations. (default: disabled)", journal_help},
	{'l', "log", true,
	 "specify the log level, the log directory and the log format"
	 "(log level default: 6 [SDOG_INFO])", log_help},
	{'n', "nosync", false, "drop O_SYNC for write of backend"},
	{'o', "optimized", false, "all NVMe paths are optimized"},
	{'p', "port", true, "specify the TCP port on which to listen "
	 "(default: 7000)"},
	{'P', "pidfile", true, "create a pid file"},
#ifdef HAVE_HTTP
	{'r', "http", true, "enable http service. (default: disabled)",
	 http_help},
#endif
	{'R', "recovery", true, "specify the recovery speed throttling",
	 recovery_help},
#ifdef HAVE_NET_TLS
	{'t', "tls", true, "use TLS for the sheep protocol (default: disabled)",
	 tls_help},
#endif
	{'u', "upgrade", false, "upgrade to the latest data layout"},
	{'v', "version", false, "show the version"},
	{'V', "vnodes", true, "set number of vnodes", vnodes_help},
	{'w', "wq-threads", true, "specify a number of threads for workqueue"},
	{'W', "wildcard-recovery", false, "wildcard recovery for first time"},
	{'x', "max-dynamic-threads", true,
	 "specify the maximum number of threads for dynamic workqueue"},
	{'y', "myaddr", true, "specify the address advertised to other sheep",
	 myaddr_help},
	{'z', "zone", true,
	 "specify the zone id (default: determined by listen address)",
	 zone_help},
	{ 0, NULL, false, NULL },
};

static void usage(int status)
{
	if (status) {
		const char *help = option_get_help(sheep_options, optopt);

		if (help) {
			printf("%s", help);
			goto out;
		}

		sd_err("Try '%s --help' for more information.", program_name);
	} else {
		struct sd_option *opt;

		printf("Sheepdog daemon (version %s)\n"
		       "Usage: %s [OPTION]... [PATH] (default: /tmp)\n"
		       "Options:\n", PACKAGE_VERSION, program_name);

		sd_for_each_option(opt, sheep_options) {
			printf("  -%c, --%-18s%s\n", opt->ch, opt->name,
			       opt->desc);
		}

		printf("\nTry '%s <option>', e.g., '%s -w', to get more detail "
		       "about specific option\n", program_name, program_name);
	}
out:
	exit(status);
}

static void sdlog_help(void)
{
	printf("Available log levels:\n"
	       "  Level      Description\n"
	       "  emerg      system has failed and is unusable\n"
	       "  alert      action must be taken immediately\n"
	       "  crit       critical conditions\n"
	       "  err        error conditions\n"
	       "  warning    warning conditions\n"
	       "  notice     normal but significant conditions\n"
	       "  info       informational notices\n"
	       "  debug      debugging messages\n");
}

static int create_pidfile(const char *filename)
{
	int fd;
	int len;
	char buffer[128];

	fd = open(filename, O_RDWR|O_CREAT|O_SYNC, 0600);
	if (fd == -1)
		return -1;

	if (lockf(fd, F_TLOCK, 0) == -1) {
		close(fd);
		return -1;
	}

	len = snprintf(buffer, sizeof(buffer), "%d\n", getpid());
	if (write(fd, buffer, len) != len) {
		close(fd);
		return -1;
	}

	/* keep pidfile open & locked forever */
	return 0;
}

static int sigfd;

static void signal_handler(int listen_fd, int events, void *data)
{
	struct signalfd_siginfo siginfo;
	int uninitialized_var(ret);

	ret = read(sigfd, &siginfo, sizeof(siginfo));
	sd_assert(ret == sizeof(siginfo));
	sd_debug("signal %d, ssi pid %d", siginfo.ssi_signo, siginfo.ssi_pid);
	switch (siginfo.ssi_signo) {
	case SIGTERM:
		sys_set_status(SD_STATUS_KILLED);
		break;
	default:
		sd_err("signal %d unhandled", siginfo.ssi_signo);
		break;
	}
}

static int init_signal(void)
{
	sigset_t mask;
	int ret;

	sigemptyset(&mask);
	sigaddset(&mask, SIGTERM);
	sigprocmask(SIG_BLOCK, &mask, NULL);

	sigfd = signalfd(-1, &mask, SFD_NONBLOCK);
	if (sigfd < 0) {
		sd_err("failed to create a signal fd: %m");
		return -1;
	}

	ret = register_event(sigfd, signal_handler, NULL);
	if (ret) {
		sd_err("failed to register signal handler (%d)", ret);
		return -1;
	}

	sd_debug("register signal_handler for %d", sigfd);

	return 0;
}

static void crash_handler(int signo, siginfo_t *info, void *context)
{
	sd_emerg("sheep exits unexpectedly (%s), "
		"si pid %d, uid %d, errno %d, code %d",
		strsignal(signo), info->si_pid, info->si_uid,
		info->si_errno, info->si_code);

	sd_backtrace();
	sd_dump_variable(__sys);

	reraise_crash_signal(signo, 1);
}

static struct system_info __sys;
struct system_info *sys = &__sys;

static int log_level = SDOG_INFO;

static int log_level_parser(const char *s)
{
	int level = loglevel_str2num(s);

	if (level < 0) {
		sd_err("Invalid log level '%s'", s);
		sdlog_help();
		return -1;
	}

	log_level = level;
	return 0;
}

static char *logdir;

static int log_dir_parser(const char *s)
{
	logdir = realpath(s, NULL);
	if (!logdir) {
		sd_err("%m");
		exit(1);
	}
	return 0;
}

static const char *log_format = "server";

static int log_format_parser(const char *s)
{
	log_format = s;
	return 0;
}

static const char *log_dst = "default"; /* default: dedicated file */

static int log_dst_parser(const char *s)
{
	log_dst = s;
	return 0;
}

static struct option_parser log_parsers[] = {
	{ "level=", log_level_parser },
	{ "dir=", log_dir_parser },
	{ "format=", log_format_parser },
	{ "dst=", log_dst_parser },
	{ NULL, NULL },
};

static int wq_net_threads;
static int wq_net_parser(const char *s)
{
	wq_net_threads = atoi(s);
	return 0;
}

static int wq_gway_threads;
static int wq_gway_parser(const char *s)
{
	wq_gway_threads = atoi(s);
	return 0;
}

static int wq_io_threads;
static int wq_io_parser(const char *s)
{
	wq_io_threads = atoi(s);
	return 0;
}

static int wq_peer_threads;
static int wq_peer_parser(const char *s)
{
	wq_peer_threads = atoi(s);
	return 0;
}

static int wq_reclaim_threads;
static int wq_reclaim_parser(const char *s)
{
	wq_reclaim_threads = atoi(s);
	return 0;
}

static int wq_gway_fwd_threads;
static int wq_gway_fwd_parser(const char *s)
{
	wq_gway_fwd_threads = atoi(s);
	return 0;
}

static int wq_remove_threads;
static int wq_remove_parser(const char *s)
{
	wq_remove_threads = atoi(s);
	return 0;
}

static int wq_remove_peer_threads;
static int wq_remove_peer_parser(const char *s)
{
	wq_remove_peer_threads = atoi(s);
	return 0;
}

static int wq_recovery_threads;
static int wq_recovery_parser(const char *s)
{
	wq_recovery_threads = atoi(s);
	return 0;
}

static int wq_async_threads;
static int wq_async_parser(const char *s)
{
	wq_async_threads = atoi(s);
	return 0;
}

static struct option_parser wq_parsers[] = {
	{ "net=", wq_net_parser },
	{ "gway=", wq_gway_parser },
	{ "io=", wq_io_parser },
	{ "peer=", wq_peer_parser },
	{ "reclaim=", wq_reclaim_parser },
	{ "gway_fwd=", wq_gway_fwd_parser },
	{ "remove=", wq_remove_parser },
	{ "remove_peer=", wq_remove_peer_parser },
	{ "recovery=", wq_recovery_parser },
	{ "async=", wq_async_parser },
};

#ifdef HAVE_NVMET
/* Describe the NVMe port in the io_* fields of a node_id */
static int nvme_port_to_nid(struct node_id *nid, const char *transport,
			    const char *tsas, const char *traddr, int trsvcid)
{
	if (str_to_addr(AF_UNSPEC, traddr, nid->io_addr, NULL) < 0) {
		sd_err("Invalid traddr '%s'", traddr);
		return -1;
	}
	nid->io_port = trsvcid;

	if (!strcmp(transport, "tcp")) {
		nid->io_type = IO_TRANSPORT_TYPE_TCP;
		if (tsas) {
			if (strncmp(tsas, "tls", 3)) {
				sd_err("invalid transport mode '%s'", tsas);
				return -1;
			}
			nid->io_flags |= IO_TRANSPORT_FLAGS_TLS;
		}
	} else if (!strcmp(transport, "rdma")) {
		if (!tsas || !strcmp(tsas, "roce"))
			nid->io_type = IO_TRANSPORT_TYPE_ROCE;
		else if (!strcmp(tsas, "rocev2"))
			nid->io_type = IO_TRANSPORT_TYPE_ROCEV2;
		else if (!strcmp(tsas, "iwarp"))
			nid->io_type = IO_TRANSPORT_TYPE_IWARP;
		else if (!strcmp(tsas, "ib"))
			nid->io_type = IO_TRANSPORT_TYPE_IB;
		else {
			sd_err("invalid transport mode '%s'", tsas);
			return -1;
		}
	} else {
		sd_err("Invalid transport '%s'", transport);
		return -1;
	}
	return 0;
}

static const char *transport, *tsas, *traddr;
static unsigned int trsvcid;

static int nvme_transport_parser(const char *s)
{
	transport = s;
	return 0;
}

static int nvme_traddr_parser(const char *s)
{
	if (!inetaddr_is_valid(s))
		return -1;
	traddr = s;
	return 0;
}

static int nvme_trsvcid_parser(const char *s)
{
	errno = 0;
	trsvcid = str_to_u16(s);
	if (errno != 0 || !trsvcid) {
		sd_err("Invalid trsvcid '%s'", s);
		return -1;
	}
	return 0;
}

static int nvme_tsas_parser(const char *s)
{
	tsas = s;
	return 0;
}

static struct option_parser nvme_parsers[] = {
	{ "transport=", nvme_transport_parser },
	{ "traddr=", nvme_traddr_parser },
	{ "trsvcid=", nvme_trsvcid_parser },
	{ "tsas=", nvme_tsas_parser },
	{ NULL, NULL },
};
#endif

static char jpath[PATH_MAX];
static bool jskip;
static uint64_t jsize;

static int journal_dir_parser(const char *s)
{
	snprintf(jpath, sizeof(jpath), "%s", s);
	return 0;
}

static int journal_size_parser(const char *s)
{
	if (option_parse_size(s, &jsize) < 0)
		return -1;
#define MIN_JOURNAL_SIZE (64*1024*1024) /* 64M */
	if (jsize < MIN_JOURNAL_SIZE) {
		sd_err("invalid size %s, must be bigger than %u(M)",
		       s, MIN_JOURNAL_SIZE/1024/1024);
		return -1;
	}
	return 0;
}

static int journal_skip_parser(const char *s)
{
	jskip = true;
	return 0;
}

static struct option_parser journal_parsers[] = {
	{ "dir=", journal_dir_parser },
	{ "size=", journal_size_parser },
	{ "skip", journal_skip_parser },
	{ NULL, NULL },
};

static uint32_t max_exec_count;
static uint64_t queue_work_interval;
static int max_exec_count_parser(const char *s)
{
	max_exec_count = strtol(s, NULL, 10);
	return 0;
}

static int queue_work_interval_parser(const char *s)
{
	queue_work_interval = strtol(s, NULL, 10);
	return 0;
}

static struct option_parser recovery_parsers[] = {
	{ "max=", max_exec_count_parser },
	{ "interval=", queue_work_interval_parser },
	{ NULL, NULL },
};

#ifdef HAVE_NET_TLS
static struct net_tls_config tls_cfg;
static bool use_tls;

/* sheep may chdir() when daemonizing; keep the paths valid */
static int tls_path(const char *s, const char **path)
{
	char *p = realpath(s, NULL);

	if (!p) {
		sd_err("invalid TLS file '%s': %m", s);
		return -1;
	}
	free((char *)*path);
	*path = p;
	return 0;
}

static int tls_ca_parser(const char *s)
{
	return tls_path(s, &tls_cfg.ca_file);
}

static int tls_cert_parser(const char *s)
{
	return tls_path(s, &tls_cfg.cert_file);
}

static int tls_key_parser(const char *s)
{
	return tls_path(s, &tls_cfg.key_file);
}

static struct option_parser tls_parsers[] = {
	{ "ca=", tls_ca_parser },
	{ "cert=", tls_cert_parser },
	{ "key=", tls_key_parser },
	{ NULL, NULL },
};

static bool tls_cfg_complete(void)
{
	if (!tls_cfg.ca_file || !tls_cfg.cert_file || !tls_cfg.key_file) {
		sd_err("tls: ca, cert and key must be specified");
		return false;
	}
	return true;
}

/* SHEEP_TLS_{CA,CERT,KEY}; empty variables count as unset */
static void tls_env(void)
{
	static const struct {
		const char *name;
		int (*parser)(const char *);
	} vars[] = {
		{ "SHEEP_TLS_CA", tls_ca_parser },
		{ "SHEEP_TLS_CERT", tls_cert_parser },
		{ "SHEEP_TLS_KEY", tls_key_parser },
	};
	const char *opt;
	bool any = false;

	for (size_t i = 0; i < ARRAY_SIZE(vars); i++) {
		opt = getenv(vars[i].name);
		if (!opt || !strlen(opt))
			continue;
		if (vars[i].parser(opt) < 0)
			exit(1);
		any = true;
	}
	if (!any)
		return;
	if (!tls_cfg_complete())
		exit(1);
	use_tls = true;
}
#endif

static size_t get_nr_nodes(void)
{
	struct vnode_info *vinfo;
	size_t nr = 1;

	vinfo = get_vnode_info();
	if (vinfo != NULL)
		nr = vinfo->nr_nodes;
	put_vnode_info(vinfo);

	return nr;
}

static int create_work_queues(void)
{
	struct work_queue *util_wq;

	if (init_work_queue(get_nr_nodes))
		return -1;

	if (wq_net_threads) {
		sd_info("# of threads in net workqueue: %d", wq_net_threads);
		sys->net_wqueue = create_fixed_work_queue("net", wq_net_threads);
	} else {
		sys->net_wqueue = create_work_queue("net", WQ_DYNAMIC);
	}
	/*
	 * Fixed rather than WQ_DYNAMIC: the write cache's asynchronous replica
	 * acks, which outlived their gateway work items, used to require that.
	 * They are gone; kept as it is not to change the threading behaviour.
	 * Sized like WQ_DYNAMIC's own growth ceiling when not configured.
	 */
	if (wq_gway_threads) {
		sd_info("# of threads in gway workqueue: %d", wq_gway_threads);
		sys->gateway_wqueue = create_fixed_work_queue("gway", wq_gway_threads);
	} else {
		sys->gateway_wqueue = create_fixed_work_queue("gway",
						work_queue_dynamic_max());
	}
	if (wq_io_threads) {
		sd_info("# of threads in io workqueue: %d", wq_io_threads);
		sys->io_wqueue = create_fixed_work_queue("io", wq_io_threads);
	} else {
		sys->io_wqueue = create_work_queue("io", WQ_DYNAMIC);
	}
	if (wq_peer_threads) {
		sd_info("# of threads in peer workqueue: %d", wq_peer_threads);
		sys->peer_wqueue = create_fixed_work_queue("peer", wq_peer_threads);
	} else {
		sys->peer_wqueue = create_work_queue("peer", WQ_DYNAMIC);
	}
	if (wq_reclaim_threads) {
		sd_info("# of threads in reclaim workqueue: %d", wq_reclaim_threads);
		sys->reclaim_wqueue = create_fixed_work_queue("reclaim", wq_reclaim_threads);
	} else {
		sys->reclaim_wqueue = create_work_queue("reclaim", WQ_DYNAMIC);
	}
	/* Same reasoning as gateway_wqueue above -- gway_fwd work can also
	 * leave an async replica-ack read outstanding past its own return.
	 */
	if (wq_gway_fwd_threads) {
		sd_info("# of threads in gway_fwd workqueue: %d", wq_gway_fwd_threads);
		sys->gateway_fwd_wqueue = create_fixed_work_queue("gway_fwd", wq_gway_fwd_threads);
	} else {
		sys->gateway_fwd_wqueue = create_fixed_work_queue("gway_fwd",
						work_queue_dynamic_max());
	}
	if (wq_remove_threads) {
		sd_info("# of threads in remove workqueue: %d", wq_remove_threads);
		sys->remove_wqueue = create_fixed_work_queue("remove", wq_remove_threads);
	} else {
		sys->remove_wqueue = create_work_queue("remove", WQ_DYNAMIC);
	}
	if (wq_remove_peer_threads) {
		sd_info("# of threads in remove_peer workqueue: %d", wq_remove_peer_threads);
		sys->remove_peer_wqueue = create_fixed_work_queue("remove_peer", wq_remove_peer_threads);
	} else {
		sys->remove_peer_wqueue = create_work_queue("remove_peer", WQ_DYNAMIC);
	}
	if (wq_recovery_threads) {
		sd_info("# of threads in rw workqueue: %d", wq_recovery_threads);
		sys->recovery_wqueue = create_fixed_work_queue("rw", wq_recovery_threads);
	} else {
		sys->recovery_wqueue = create_work_queue("rw", WQ_DYNAMIC);
	}
	sys->deletion_wqueue = create_ordered_work_queue("deletion");
	sys->block_wqueue = create_ordered_work_queue("block");
	sys->md_wqueue = create_ordered_work_queue("md");
	sys->nvmet_flush_wqueue = create_ordered_work_queue("nvmet_flush");
	sys->nvmet_resv_wqueue = create_ordered_work_queue("nvmet_resv");
	sys->nvmet_lbas_wqueue = create_ordered_work_queue("nvmet_lbas");
	if (wq_async_threads) {
		sd_info("# of threads in async_req workqueue: %d", wq_async_threads);
		sys->areq_wqueue = create_fixed_work_queue("async_req", wq_async_threads);
	} else {
		sys->areq_wqueue = create_work_queue("async_req", WQ_DYNAMIC);
	}
	if (!sys->gateway_wqueue || !sys->io_wqueue || !sys->recovery_wqueue ||
	    !sys->deletion_wqueue || !sys->block_wqueue || !sys->md_wqueue ||
	    !sys->areq_wqueue || !sys->peer_wqueue || !sys->reclaim_wqueue ||
	    !sys->gateway_fwd_wqueue || !sys->nvmet_flush_wqueue ||
	    !sys->nvmet_resv_wqueue || !sys->nvmet_lbas_wqueue)
			return -1;

	util_wq = create_ordered_work_queue("util");
	if (!util_wq)
		return -1;
	register_util_wq(util_wq);

	return 0;
}

static void check_host_env(void)
{
	struct rlimit r;

	if (getrlimit(RLIMIT_CORE, &r) < 0)
		sd_debug("failed to get core %m");
	else if (r.rlim_cur < RLIM_INFINITY)
		sd_debug("allowed core file size %lu, suggested unlimited",
			 r.rlim_cur);

	/*
	 * Disable glibc's dynamic mmap threshold and set it as 512k.
	 *
	 * We have to disable dynamic threshold because its inefficiency to
	 * release freed memory back to OS. Setting it as 512k practically means
	 * allocation larger than or equal to 512k will use mmap() for malloc()
	 * and munmap() for free(), guaranteeing allocated memory will not be
	 * cached in the glibc's ptmalloc internal pool.
	 *
	 * 512k is not a well tested optimal value for IO request size, I choose
	 * it because it is default value for disk drive that it can transfer at
	 * a time. So default installation of guest will issue at most 512K
	 * sized request.
	 */
	mallopt(M_MMAP_THRESHOLD, 512 * 1024);
}

static int lock_and_daemon(bool daemonize, const char *base_dir)
{
	int ret, devnull_fd = 0, status = 0;
	int pipefd[2];

	ret = pipe(pipefd);
	if (ret < 0)
		panic("pipe() for passing exit status failed: %m");

	if (daemonize) {
		switch (fork()) {
		case 0:
			break;
		case -1:
			panic("fork() failed during daemonize: %m");
			break;
		default:
			ret = read(pipefd[0], &status, sizeof(status));
			if (ret != sizeof(status))
				panic("read exit status failed: %m");

			_exit(status);
			break;
		}

		if (setsid() == -1) {
			sd_err("becoming a leader of a new session failed: %m");
			status = 1;
			goto end;
		}

		switch (fork()) {
		case 0:
			break;
		case -1:
			sd_err("fork() failed during daemonize: %m");
			status = 1;
			goto end;
		default:
			_exit(0);
			break;
		}

		if (chdir("/")) {
			sd_err("chdir to / failed: %m");
			status = 1;
			goto end;
		}

		devnull_fd = open("/dev/null", O_RDWR);
		if (devnull_fd < 0) {
			sd_err("opening /dev/null failed: %m");
			status = 1;
			goto end;
		}
	}

	ret = lock_base_dir(base_dir);
	if (ret < 0) {
		sd_err("locking directory: %s failed", base_dir);
		status = 1;
		goto end;
	}

	if (daemonize) {
		/*
		 * now we can use base_dir/sheep.log for logging error messages,
		 * we can close 0, 1, and 2 safely
		 */
		dup2(devnull_fd, 0);
		dup2(devnull_fd, 1);
		dup2(devnull_fd, 2);

		close(devnull_fd);
	}

end:
	ret = write(pipefd[1], &status, sizeof(status));
	if (ret != sizeof(status))
		panic("writing exit status failed: %m");

	return status;
}

static void sighup_handler(int signo, siginfo_t *info, void *context)
{
	if (unlikely(logger_pid == -1))
		return;

	/* forward SIGHUP for log rotating */
	kill(logger_pid, SIGHUP);
}

static void show_features(int feat) /* feat: 0; show cdrv only */
{
	struct cluster_driver *cdrv;

	fprintf(stdout, "\nSupported features:\n");
	/* show cluster driver */
	if (!sys->cdrv) {
		fprintf(stdout, "\tCluster drivers:");
		FOR_EACH_CLUSTER_DRIVER(cdrv) {
			fprintf(stdout, " %s", cdrv->name);
		}
		fprintf(stdout, "\n");
	}

	if (feat) {
		/* show other features */
		fprintf(stdout, "\tMiscellaneous:");
		int have_feats = 0;
#ifdef HAVE_HTTP
		fprintf(stdout, " http");
		have_feats = 1;
#endif
#ifdef HAVE_NFS
		fprintf(stdout, " nfs");
		have_feats = 1;
#endif
#ifdef HAVE_NVMET
		fprintf(stdout, " nvmet");
		have_feats = 1;
#endif
#ifdef HAVE_DISKVNODES
		fprintf(stdout, " diskvnodes");
		have_feats = 1;
#endif
#ifdef HAVE_LTTNG_UST
		fprintf(stdout, " lttng-ust");
		have_feats = 1;
#endif
#ifdef HAVE_RDMA
		fprintf(stdout, " rdma");
		have_feats = 1;
#endif
#ifdef HAVE_TRACE
		fprintf(stdout, " trace");
		have_feats = 1;
#endif
#ifdef HAVE_SYSTEMD
		fprintf(stdout, " systemd");
		have_feats = 1;
#endif
		if (!have_feats)
			fprintf(stdout, " none");
		fprintf(stdout, "\n");
	}
}

#define JOIN_WAIT_WARN_INTERVAL 30 /* seconds */

/*
 * Log a periodic warning while this node is stuck in SD_STATUS_WAIT, since
 * a cluster driver (etcd, corosync, zookeeper) that silently fails to
 * deliver the accept event otherwise leaves clients retrying forever
 * against an unformed cluster with no visible error anywhere.
 */
static void warn_if_stuck_waiting(void)
{
	static time_t wait_since, last_warn;
	time_t now;

	if (sys_get_status() != SD_STATUS_WAIT) {
		wait_since = 0;
		return;
	}

	now = time(NULL);
	if (!wait_since) {
		wait_since = now;
		return;
	}
	if (now - wait_since < JOIN_WAIT_WARN_INTERVAL ||
	    now - last_warn < JOIN_WAIT_WARN_INTERVAL)
		return;

	last_warn = now;
	if (sys->cinfo.ctime == 0)
		sd_warn("still waiting for 'dog cluster format' after %lds",
			(long)(now - wait_since));
	else
		sd_warn("still waiting to join the cluster after %lds, "
			"check connectivity to the other nodes and to the "
			"cluster driver (etcd/corosync/zookeeper)",
			(long)(now - wait_since));
}

int main(int argc, char **argv, char **envp)
{
	int ch, longindex, ret, port = SD_LISTEN_PORT;
	int rc = 1, num;
	const char *dirp = DEFAULT_OBJECT_DIR, *short_options;
	char *dir, *pid_file = NULL, *bindaddr = NULL, log_path[PATH_MAX],
		*argp = NULL, *base_dir = NULL, *log_options = NULL;
	const char *cdrv_options = NULL, *opt = NULL;
	bool explicit_addr = false;
#ifdef HAVE_RDMA
	bool use_rdma = false;
#endif
	bool daemonize = true;
	int32_t nr_vnodes = -1;
	int64_t zone = -1;
	uint32_t max_dynamic_threads = 0;
	struct option *long_options;
#ifdef HAVE_HTTP
	const char *http_options = NULL;
#endif
	static struct logger_user_info sheep_info;
	struct stat logdir_st;
	enum log_dst_type log_dst_type;

	sys->cinfo.flags |= SD_CLUSTER_FLAG_AUTO_VNODES;
	sys->node_status = SD_NODE_STATUS_INITIALIZATION;
	sys->max_store_cache = DEFAULT_MAX_STORE_CACHE;

	sys->rthrottling.max_exec_count = 0;
	sys->rthrottling.queue_work_interval = 0;
	sys->rthrottling.throttling = false;

	install_crash_handler(crash_handler);
	signal(SIGPIPE, SIG_IGN);

	install_sighandler(SIGHUP, sighup_handler, false);

	cdrv_options = getenv("SHEEP_CLUSTER_DRIVER");
	log_options = getenv("SHEEP_LOGGING");
	pid_file = getenv("SHEEP_PID_FILE");
	base_dir = getenv("SHEEP_BASE_DIR");
	if ((bindaddr = getenv("SHEEP_BINDADDR"))) {
		if (!inetaddr_is_valid(bindaddr))
			bindaddr = NULL;
	}
	if ((opt = getenv("SHEEP_ADDR"))) {
		if (str_to_addr(AF_UNSPEC, opt, sys->this_node.nid.addr,
				&sys->this_node.nid.port) == 0) {
			explicit_addr = true;
		}
	}
	if ((opt = getenv("SHEEP_PORT")) && strlen(opt)) {
		port = str_to_u16(opt);
		if (errno != 0 || port < 1) {
			sd_err("Invalide port number '%s'", opt);
			port = SD_LISTEN_PORT;
		}
	}
	if ((opt = getenv("SHEEP_ZONE")) && strlen(opt)) {
		zone = str_to_u32(opt);
		if (errno != 0) {
			sd_err("Invalid zone id '%s': must be "
			       "an integer between 0 and %u",
			       opt, UINT32_MAX);
			exit(1);
		}
	}
#ifdef HAVE_NET_TLS
	tls_env();
#endif
	if ((opt = getenv("SHEEP_VNODES")) && strlen(opt)) {
		nr_vnodes = str_to_u16(opt);
		if (errno != 0) {
			sd_err("Invalid number of vnodes '%s'", opt);
			exit(1);
		} else if (nr_vnodes > 0)
			sys->cinfo.flags &= ~SD_CLUSTER_FLAG_AUTO_VNODES;
	}
	if ((opt = getenv("SHEEP_JOURNAL")) && strlen(opt)) {
		if (option_parse((char *)opt, ",", journal_parsers) < 0) {
			sd_err("Invalid SHEEP_JOURNAL='%s'", opt);
			exit(1);
		}
		if (!jsize) {
			sd_err("you must specify size for journal");
			exit(1);
		}
		uatomic_set_true(&sys->use_journal);
	}
#ifdef HAVE_HTTP
	http_options = getenv("SHEEP_HTTP");
#endif
#ifdef HAVE_NVMET
	transport = getenv("SHEEP_TRANSPORT");
	if (transport) {
		tsas = getenv("SHEEP_TSAS");
		if ((traddr = getenv("SHEEP_TRADDR"))) {
			if (!inetaddr_is_valid(traddr)) {
				sd_err("Invalid value SHEEP_TRADDR='%s'", opt);
				exit(1);
			}
		}
		if ((opt = getenv("SHEEP_TRSVCID")) && strlen(opt)) {
			trsvcid = str_to_u16(opt);
			if (errno != 0) {
				sd_err("Invalid value SHEEP_TRSVCID='%s'", opt);
				exit(1);
			}
		}
	}
#endif
	if ((opt = getenv("SHEEP_OPTIONS"))) {
		char *sheep_opts = strdup(opt);
		int o;
		char *p = strtok((char *)sheep_opts, ",");
		do {
			if (!p)
				break;
			for (o = 0; o < ARRAY_SIZE(sheep_options); o++) {
				if (sheep_options[o].has_arg)
					continue;
				if (!sheep_options[o].name)
					break;
				if (strcmp(p, sheep_options[o].name))
					continue;
				switch (sheep_options[o].ch) {
				case 'n':
					sys->nosync = true;
					break;
				case 'D':
					sys->backend_dio = true;
					break;
				case 'f':
					daemonize = true;
					break;
				case 'o':
					sys->all_nodes_optimized = true;
					break;
				case 'u':
					sys->upgrade = true;
					break;
				case 'W':
					wildcard_recovery = true;
					break;
				case 'g':
					nr_vnodes = 0;
					break;
				default:
					break;
				}
			}
		} while ((p = strtok(NULL, ",")));
		free(sheep_opts);
	}

	long_options = build_long_options(sheep_options);
	short_options = build_short_options(sheep_options);
	while ((ch = getopt_long(argc, argv, short_options, long_options,
				 &longindex)) >= 0) {
		switch (ch) {
		case 'p':
			port = str_to_u16(optarg);
			if (errno != 0 || port < 1) {
				sd_err("Invalid port number '%s'", optarg);
				exit(1);
			}
			break;
		case 'P':
			pid_file = optarg;
			break;
#ifdef HAVE_HTTP
		case 'r':
			http_options = optarg;
			break;
#endif
		case 'l':
			log_options = optarg;
			break;
		case 'n':
			sys->nosync = true;
			break;
		case 'o':
			sys->all_nodes_optimized = true;
			break;
		case 'y':
			if (str_to_addr(AF_UNSPEC, optarg,
					sys->this_node.nid.addr,
					&sys->this_node.nid.port) < 0) {
				sd_err("Invalid address: '%s'", optarg);
				exit(1);
			}
			explicit_addr = true;
			break;
		case 'D':
			sys->backend_dio = true;
			break;
		case 'f':
			daemonize = false;
			break;
		case 'g':
			if (nr_vnodes > 0) {
				sd_err("Options '-g' and '-V' can not be both specified");
				exit(1);
			}
			nr_vnodes = 0;
			break;
		case 'C':
			sys->max_store_cache = str_to_u32(optarg);
			if (errno != 0) {
				sd_err("Invalid store cache size '%s': must be "
				       "an integer between 0 and %u", optarg,
				       UINT32_MAX);
				exit(1);
			}
			break;
		case 'z':
			zone = str_to_u32(optarg);
			if (errno != 0) {
				sd_err("Invalid zone id '%s': must be "
				       "an integer between 0 and %u", optarg,
				       UINT32_MAX);
				exit(1);
			}
			sys->this_node.zone = zone;
			break;
		case 'u':
			sys->upgrade = true;
			break;
		case 'c':
			cdrv_options = optarg;
			break;
#ifdef HAVE_NVMET
		case 'i':
			if (option_parse(optarg, ",", nvme_parsers) < 0)
				exit(1);
			if (!transport) {
				sd_err("nvme: transport must be specified");
				exit(1);
			}
			break;
#endif
#ifdef HAVE_NET_TLS
		case 't':
			if (option_parse(optarg, ",", tls_parsers) < 0 ||
			    !tls_cfg_complete())
				exit(1);
			use_tls = true;
			break;
#endif
#ifdef HAVE_RDMA
		case 'I':
			use_rdma = true;
			sys->this_node.nid.type = IO_TRANSPORT_TYPE_RDMA;
			break;
#endif
		case 'j':
			uatomic_set_true(&sys->use_journal);
			if (option_parse(optarg, ",", journal_parsers) < 0)
				exit(1);
			if (!jsize) {
				sd_err("you must specify size for journal");
				exit(1);
			}
			break;
		case 'b':
			if (!inetaddr_is_valid(optarg))
				exit(1);
			bindaddr = optarg;
			break;
		case 'h':
			usage(0);
			break;
		case 'R':
			if (option_parse(optarg, ",", recovery_parsers) < 0)
				exit(1);
			sys->rthrottling.max_exec_count = max_exec_count;
			sys->rthrottling.queue_work_interval
						 = queue_work_interval;
			if (max_exec_count > 0 && queue_work_interval > 0)
				sys->rthrottling.throttling = true;
			break;
		case 'v':
			fprintf(stdout, "Sheepdog daemon version %s\n",
				PACKAGE_VERSION);
			show_features(1);
			exit(0);
			break;
		case 'V':
			sys->cinfo.flags &= ~SD_CLUSTER_FLAG_AUTO_VNODES;
			if (nr_vnodes == 0) {
				sd_err("Options '-g' and '-V' can not be both specified");
				exit(1);
			}
			nr_vnodes = str_to_u16(optarg);
			if (errno != 0 || nr_vnodes < 1) {
				sd_err("Invalid number of vnodes '%s': must be "
					"an integer between 1 and %u",
					optarg, UINT16_MAX);
				exit(1);
			}
			break;
		case 'W':
			wildcard_recovery = true;
			break;
		case 'w':
			if (option_parse(optarg, ",", wq_parsers) < 0)
				exit(1);
			break;
		case 'x':
			max_dynamic_threads = str_to_u32(optarg);
			if (errno != 0 || max_dynamic_threads < 1) {
				sd_err("Invalid number of threads '%s': "
				       "must be an integer between 1 and %"PRIu32,
				       optarg, UINT32_MAX);
				exit(1);
			}
			set_max_dynamic_threads((size_t)max_dynamic_threads);
			break;
		default:
			usage(1);
			break;
		}
	}

	if (!cdrv_options) {
		sd_err("No cluster driver options specified");
		show_features(0);
		exit(1);
	}
	sys->cdrv = find_cdrv(cdrv_options);
	if (!sys->cdrv) {
		sd_err("Invalid cluster driver '%s'", cdrv_options);
		show_features(0);
		exit(1);
	}
	sys->cdrv_option = get_cdrv_option(sys->cdrv, cdrv_options);

	if (log_options) {
		if (option_parse(log_options, ",", log_parsers) < 0)
			exit(1);
	}

	#ifdef HAVE_DISKVNODES
	sys->cinfo.flags |= SD_CLUSTER_FLAG_DISKMODE;
	#endif

	sheep_info.port = port;
	early_log_init(log_format, &sheep_info);

	if (nr_vnodes == 0) {
		sys->gateway_only = true;
		sys->disk_space = 0;
	} else if (nr_vnodes == -1)
		nr_vnodes = SD_DEFAULT_VNODES;

	if (optind != argc)
		base_dir = argv[optind];
	if (base_dir) {
		argp = strdup(base_dir);
		dirp = strtok(base_dir, ",");
	}

	ret = sd_inode_actor_init(sheep_bnode_writer, sheep_bnode_reader);
	if (ret)
		exit(1);

	if (!strcmp(log_dst, "default"))
		log_dst_type = LOG_DST_DEFAULT;
	else if (!strcmp(log_dst, "stdout"))
		log_dst_type = LOG_DST_STDOUT;
	else if (!strcmp(log_dst, "syslog"))
		log_dst_type = LOG_DST_SYSLOG;
	else {
		sd_err("invalid type of log destination: %s", log_dst);
		exit(1);
	}

	if (logdir) {
		if (log_dst_type != LOG_DST_DEFAULT) {
			sd_err("logdir (%s) is specified but logging"
			       " destination is %s", logdir,
			       log_dst_type == LOG_DST_STDOUT
			       ? "stdout" : "syslog");
			exit(1);
		}

		memset(&logdir_st, 0, sizeof(logdir_st));
		ret = stat(logdir, &logdir_st);
		if (ret < 0) {
			sd_err("stat() failed on %s, %m", logdir);
			exit(1);
		}

		if (!S_ISDIR(logdir_st.st_mode)) {
			sd_err("log dir: %s is not a directory", logdir);
			exit(1);
		}
	}

	ret = init_base_path(dirp);
	if (ret)
		exit(1);

	dir = realpath(dirp, NULL);
	if (!dir) {
		sd_err("%m");
		exit(1);
	}

	snprintf(log_path, sizeof(log_path), "%s/" LOG_FILE_NAME,
		 logdir ?: dir);

	free(logdir);

	srandom(port);

	if (daemonize && log_dst_type == LOG_DST_STDOUT)
		daemonize = false;

	if (lock_and_daemon(daemonize, dir)) {
		free(argp);
		goto cleanup_dir;
	}

	ret = log_init(program_name, log_dst_type, log_level, log_path);
	if (ret) {
		free(argp);
		goto cleanup_dir;
	}

	ret = init_global_pathnames(dir, argp);
	free(argp);
	if (ret)
		goto cleanup_log;

	ret = init_event(EPOLL_SIZE);
	if (ret)
		goto cleanup_log;

	ret = init_config_file();
	if (ret)
		goto cleanup_log;

#ifdef HAVE_NET_TLS
	if (use_tls) {
		ret = net_tls_init(&tls_cfg);
		if (ret)
			goto cleanup_log;
		sd_info("TLS enabled for the sheep protocol");
	}
#endif

	ret = create_listen_port(bindaddr, port);
	if (ret)
		goto cleanup_log;

#ifdef HAVE_RDMA
	if (use_rdma && rdma_create_listen_port(bindaddr, port))
		goto cleanup_log;
#endif

	ret = init_unix_domain_socket(dir);
	if (ret)
		goto cleanup_log;

	local_request_init();

	ret = init_signal();
	if (ret)
		goto cleanup_log;

#ifdef HAVE_NVMET
	/* The NVMe port is part of this node's id, so set it up first */
	if (transport) {
		if (!traddr)
			traddr = "127.0.0.1";
		if (!trsvcid)
			trsvcid = 4420;
		ret = nvme_port_to_nid(&sys->this_node.nid, transport, tsas,
				       traddr, trsvcid);
		if (ret)
			goto cleanup_log;
	}
#endif

	/* This function must be called before create_cluster() */
	ret = init_disk_space(dir);
	if (ret)
		goto cleanup_log;

	ret = create_cluster(port, zone, nr_vnodes, explicit_addr);
	if (ret) {
		sd_err("failed to create sheepdog cluster");
		goto cleanup_log;
	}

	ret = start_node_connectivity_monitor();
	if (ret)
		goto cleanup_journal;

	/* We should init trace for work queue before journal init */
	ret = wq_trace_init();
	if (ret) {
		sd_err("failed to init trace for work queue");
		goto cleanup_log;
	}

	/* We should init journal file before backend init */
	if (uatomic_is_true(&sys->use_journal)) {
		if (!strlen(jpath))
			/* internal journal */
			memcpy(jpath, dir, strlen(dir));
		sd_debug("%s, %"PRIu64", %d", jpath, jsize, jskip);
		ret = journal_file_init(jpath, jsize, jskip);
		if (ret)
			goto cleanup_cluster;
	}

	init_fec();

	/*
	 * After this function, we are multi-threaded.
	 *
	 * Put those init functions that need single threaded environment, for
	 * e.g, signal handling, above this call and those need multi-threaded
	 * environment, for e.g, work queues below.
	 */
	ret = create_work_queues();
	if (ret)
		goto cleanup_journal;

	ret = sockfd_init();
	if (ret)
		goto cleanup_journal;

	ret = init_store_driver(sys->gateway_only);
	if (ret)
		goto cleanup_journal;

	ret = trace_init();
	if (ret)
		goto cleanup_journal;

	#ifdef HAVE_HTTP
	if (http_options && http_init(http_options) != 0)
		goto cleanup_journal;
	#endif

	#ifdef HAVE_NFS
	ret = nfs_init(NULL);
	if (ret)
		goto cleanup_journal;
	#endif

	#ifdef HAVE_NVMET
	if (transport) {
		ret = nofuse_init();
		if (ret)
			goto cleanup_journal;
	}
	#endif
	if (pid_file && (create_pidfile(pid_file) != 0)) {
		sd_err("failed to pid file '%s' - %m", pid_file);
		goto cleanup_journal;
	}

	if (chdir(dir) < 0) {
		sd_err("failed to chdir to %s: %m", dir);
		goto cleanup_pid_file;
	}

	check_host_env();
	sd_info("sheepdog daemon (version %s) started", PACKAGE_VERSION);

	send_join_request();

	while ((num = uatomic_read(&sys->nr_outstanding_reqs)) != 0 ||
	       (sys_get_status() != SD_STATUS_KILLED &&
		sys_get_status() != SD_STATUS_SHUTDOWN)) {
		if (sys_get_status() == SD_STATUS_SHUTDOWN && num)
			sd_debug("%d outstanding requests", num);
#ifdef HAVE_SYSTEMD
		sd_notifyf(0, "READY=1\n"
			   "STATUS=Processing events...\n"
			   "MAINPID=%lu",
			   (unsigned long)getpid());
#endif
		event_loop(1000);
		warn_if_stuck_waiting();
	}
	if (sys_get_status() == SD_STATUS_KILLED) {
		rc = 1;
		sd_info("killed");
	} else {
		rc = 0;
		sd_info("shutdown");
	}

cleanup_pid_file:
	if (pid_file)
		unlink(pid_file);

cleanup_journal:
	#ifdef HAVE_NVMET
	nofuse_exit();
	#endif
	if (uatomic_is_true(&sys->use_journal)) {
		sd_info("cleaning journal file");
		clean_journal_file(jpath);
	}

cleanup_cluster:
	leave_cluster();

cleanup_log:
	log_close();

cleanup_dir:
	free(dir);

	return rc;
}
