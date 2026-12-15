#
# Copyright 2010 Red Hat, Inc.
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; see the file COPYING.  If not, write to
# the Free Software Foundation, 675 Mass Ave, Cambridge, MA 02139, USA.
#

MAINTAINERCLEANFILES	= Makefile.in

AM_CFLAGS		=

AM_CPPFLAGS		= -I$(top_builddir)/include -I$(top_srcdir)/include \
			  $(libacrd_CFLAGS) $(corosync_CFLAGS)

sbin_PROGRAMS		= sheep

sheep_SOURCES		= sheep.c group.c request.c gateway.c vdi.c acl.c resv.c \
			  journal.c ops.c recovery.c cluster/local.c \
			  object_list_cache.c \
			  store/common.c store/md.c \
			  store/plain_store.c store/tree_store.c \
			  config.c migrate.c

if BUILD_HTTP
sheep_SOURCES		+= http/http.c http/kv.c http/s3.c http/swift.c \
			   http/oalloc.c http/api.c
endif

if BUILD_NVMET
sheep_SOURCES		+= nvmet/nofuse.c nvmet/nvmeof.c nvmet/port.c \
			   nvmet/queue.c nvmet/tcp.c \
			   nvmet/vdi.c
if BUILD_IO_URING
sheep_SOURCES		+= nvmet/uring.c
endif
if BUILD_RDMA
sheep_SOURCES		+= nvmet/rdma.c
endif
if BUILD_CRYPTO
sheep_SOURCES		+= nvmet/auth.c
if BUILD_GNUTLS
sheep_SOURCES		+= nvmet/crypto-gnutls.c
else
sheep_SOURCES		+= nvmet/crypto-openssl.c
endif
endif
if BUILD_TLS
if BUILD_GNUTLS
sheep_SOURCES		+= nvmet/gnutls.c
else
sheep_SOURCES		+= nvmet/tls.c
endif
else
sheep_SOURCES		+= nvmet/notls.c
endif
endif

if BUILD_NFS
sheep_SOURCES		+= nfs/nfsd.c nfs/nfs.c nfs/xdr.c nfs/mount.c nfs/fs.c
endif

if BUILD_COROSYNC
sheep_SOURCES		+= cluster/corosync.c
endif
if BUILD_ZOOKEEPER
sheep_SOURCES		+= cluster/zookeeper.c
endif
if BUILD_SHEPHERD
sheep_SOURCES		+= cluster/shepherd.c
endif
if BUILD_ETCD
sheep_SOURCES		+= cluster/etcd.c etcd/client.c etcd/neon.c
endif

if BUILD_TRACE
AM_CPPFLAGS		+= -DENABLE_TRACE
sheep_SOURCES		+= trace/trace.c trace/mcount.S trace/graph.c trace/checker.c
endif

if BUILD_RDMA
sheep_SOURCES		+= rdma_server.c rdma_client.c
endif

sheep_LDADD	  	= ../lib/libsd.a ../lib/libisa.a -luuid -lpthread -lm -ljson-c \
			  -lurcu-bp \
			  $(libacrd_LIBS) $(corosync_LIBS) $(NET_TLS_LIBS) $(LIBS)

if BUILD_RDMA
sheep_LDADD		+= -libverbs -lrdmacm
endif

if BUILD_NFS
sheep_LDADD		+= -lrt
endif

if BUILD_HTTP
sheep_LDADD		+= $(CRYPT_LIBS)
endif

if BUILD_NVMET
if BUILD_GNUTLS
sheep_LDADD		+= -lgnutls
else
sheep_LDADD		+= -lssl -lcrypto
endif
if BUILD_KEYUTILS
sheep_LDADD		+= -lkeyutils
endif
if BUILD_IO_URING
sheep_LDADD		+= -luring
endif
endif

if BUILD_TRACE
sheep_LDADD		+= -lbfd -liberty -lsframe -lz -lzstd
endif

if BUILD_SYSTEMD
sheep_LDADD		+= -lsystemd
endif

if BUILD_ETCD
sheep_LDADD		+= -lneon
endif

sheep_DEPENDENCIES	= ../lib/libsd.a ../lib/libisa.a

noinst_HEADERS		= sheep_priv.h cluster.h http/http.h trace/trace.h \
			  nfs/nfs.h nfs/fs.h

if BUILD_RDMA
noinst_HEADERS		+= rdma.h
endif

EXTRA_DIST		= http/openapi.json

# The OpenAPI document of the 'api' http driver, as a C string (see api.c)
BUILT_SOURCES		= http/openapi.inc
CLEANFILES		= http/openapi.inc
AM_CPPFLAGS		+= -I$(builddir)/http

http/openapi.inc: $(srcdir)/http/openapi.json
	@mkdir -p http
	sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/^/"/' -e 's/$$/\\n"/' \
		$< > $@

if BUILD_EARTHQUAKE
sheep_LDADD		+= -leq_embed
endif

# for LTTng ust tracepoints
AM_CPPFLAGS		+= -I$(top_srcdir)/sheep/tracepoint
noinst_HEADERS		+=  tracepoint/request_tp.h

if BUILD_LTTNG_UST
sheep_SOURCES	+= tracepoint/request_tp.c
endif

all-local:
	@echo Built sheep

clean-local:
	rm -f sheep *.o gmon.out *.da *.bb *.bbg

# support for GNU Flymake
check-syntax:
	$(COMPILE) -fsyntax-only $(CHK_SOURCES)

check-style:
	@$(CHECK_STYLE) $(sheep_SOURCES) $(noinst_HEADERS)

coverage:
	@lcov -d . -c -o sheep.info
