#!/bin/bash -x

ENV="etcd-cluster.env"
SHEEP="sheep-cluster.yaml"
DOG=../dog/dog

# empty: only format the cluster, don't create the NVMe subsystem
# tls:   encrypt the sheep protocol, see setup_tls below
for arg in "$@"; do
    case "$arg" in
    empty) format_only=1 ;;
    tls) tls=1 ;;
    *) echo "usage: $0 [empty] [tls]" >&2; exit 1 ;;
    esac
done

# The users of the admin API need a dog built with --enable-http
if ! $DOG cluster 2>&1 | grep -q '^  cluster user$'; then
    echo "$DOG has no 'cluster user', configure it with --enable-http" >&2
    exit 1
fi

NODES=$(seq 0 4)

eval $(grep -E '^(SHEEP_STORE|STORE|SHEEP[0-9]+_IP)=' $ENV)

TLS_DIR=${STORE}/tls

# Issue a certificate signed by ca.key, usable as TLS server and client
gen_cert() {
    local name=$1 san=$2 dir=${TLS_DIR}

    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout $dir/$name.key -out $dir/$name.csr -subj "/CN=$name" || exit 1
    openssl x509 -req -in $dir/$name.csr -CA $dir/ca.pem -CAkey $dir/ca.key \
        -CAcreateserial -days 825 -out $dir/$name.pem -extfile <(
            echo "keyUsage=digitalSignature"
            echo "extendedKeyUsage=serverAuth,clientAuth"
            [ -n "$san" ] && echo "subjectAltName=$san") || exit 1
    chmod 600 $dir/$name.key
    rm -f $dir/$name.csr
}

install_file() {
    [ "$1" -ef "$2" ] || install -m $3 "$1" "$2" || exit 1
}

# Install ca.pem, cert.pem and key.pem in ${STORE}/<node>/tls, which is the
# tls directory below the base directory of the sheep in the container,
# where it uses them when SHEEP_TLS is set (sheep-cluster.yaml).  The CA
# and the certificate of dog stay in ${STORE}/tls, and the dog run here
# uses TLS, too.
#
# SHEEP_TLS_CA, SHEEP_TLS_CERT and SHEEP_TLS_KEY pass in a CA and one
# certificate and key, used by all the sheep and dog.  Otherwise a CA is
# generated, or kept from a previous run, and every sheep and dog get a
# certificate of their own.
setup_tls() {
    local dir=${TLS_DIR} node

    if [ -n "${SHEEP_TLS_CA}${SHEEP_TLS_CERT}${SHEEP_TLS_KEY}" ]; then
        if [ -z "${SHEEP_TLS_CA}" -o -z "${SHEEP_TLS_CERT}" -o \
             -z "${SHEEP_TLS_KEY}" ]; then
            echo "SHEEP_TLS_CA, SHEEP_TLS_CERT and SHEEP_TLS_KEY" \
                 "must be set together" >&2
            exit 1
        fi
        # a key of a generated CA doesn't belong to another one
        cmp -s "${SHEEP_TLS_CA}" $dir/ca.pem || rm -f $dir/ca.key
        install_file "${SHEEP_TLS_CA}" $dir/ca.pem 644
        for node in ${NODES}; do
            install_file "${SHEEP_TLS_CERT}" $dir/sheep${node}.pem 644
            install_file "${SHEEP_TLS_KEY}" $dir/sheep${node}.key 600
        done
        export SHEEPDOG_DOG_TLS_CERT=$(realpath "${SHEEP_TLS_CERT}")
        export SHEEPDOG_DOG_TLS_KEY=$(realpath "${SHEEP_TLS_KEY}")
    else
        # keep the CA, so that certificates issued by it stay valid
        if [ ! -f $dir/ca.key ]; then
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
                -nodes -keyout $dir/ca.key -out $dir/ca.pem -days 3650 \
                -subj "/CN=sheepdog cluster CA" || exit 1
            chmod 600 $dir/ca.key
        fi
        for node in ${NODES}; do
            local ip=SHEEP${node}_IP
            gen_cert sheep${node} "DNS:sheep${node}${!ip:+,IP:${!ip}}"
        done
        gen_cert dog
        export SHEEPDOG_DOG_TLS_CERT=$dir/dog.pem
        export SHEEPDOG_DOG_TLS_KEY=$dir/dog.key
    fi
    export SHEEPDOG_DOG_TLS_CA=$dir/ca.pem
    export SHEEP_TLS=1

    # the node directories belong to root, see above
    local cmd="set -e"
    for node in ${NODES}; do
        cmd+="; mkdir -p /store/${node}/tls"
        cmd+="; cp /store/tls/ca.pem /store/${node}/tls/ca.pem"
        cmd+="; cp /store/tls/sheep${node}.pem /store/${node}/tls/cert.pem"
        cmd+="; cp /store/tls/sheep${node}.key /store/${node}/tls/key.pem"
        cmd+="; chmod 600 /store/${node}/tls/key.pem"
    done
    echo "${cmd}" | docker run -i --rm --volume ${STORE}:/store busybox sh ||
        exit 1
    rm -f $dir/sheep[0-9]*.pem $dir/sheep[0-9]*.key
}

# The sheepN-data volume bind-mounts ${STORE}/<node> from the host, but
# unlike a plain compose bind-mount, a named volume's bind driver_opts
# won't auto-create a missing source -- it just fails the 'up' below.
# ${STORE} defaults to /var/lib/sheep, which the invoking user typically
# can't create or write to directly, so create the node directories from
# a throwaway container instead -- dockerd itself runs as root and can
# always create its own bind-mount sources.
# ${STORE}/tls, kept by cleanup.sh, is handed to the invoking user, who
# creates the certificates in it and whose dog reads them.
echo "mkdir -p /store/0 /store/1 /store/2 /store/3 /store/4" \
     "${tls:+&& mkdir -p /store/tls && chown $(id -u):$(id -g) /store/tls}" | \
    docker run -i --rm --volume ${STORE}:/store busybox sh

[ "${tls}" ] && setup_tls

for node in ${NODES}; do
    docker compose --env-file ${ENV} -f ${SHEEP} up -d sheep${node}
done
# nginx serving the KV/S3 interface and the admin API of the sheep
docker compose --env-file ${ENV} -f ${SHEEP} up -d nginx

# The admin API, served by sheep0 through nginx
API_URL=${SHEEP_API_URL:-http://localhost/sheepdog/api}

# api <method> <path> [<JSON body>]: a request to the admin API as the user
# below; fails on an HTTP error, after printing the error sheep returned
api() {
    curl -sS --fail-with-body --retry 5 --retry-connrefused \
        -u "${API_USER}:${API_PASSWORD}" -X "$1" \
        ${3:+-H 'Content-Type: application/json' -d "$3"} \
        "${API_URL}$2" || { echo; exit 1; }
}

# Formatting and the users stay with dog: the users are kept in a VDI, so
# the API can't authenticate a request before the cluster is formatted,
# and it has no requests for the users
$DOG cluster format -l -U
# The user of the admin API, below /sheepdog/api, kept in the cluster
API_USER=${SHEEP_API_USER:-admin}
API_PASSWORD=${SHEEP_API_PASSWORD:-$(openssl rand -base64 12)}
$DOG cluster user add ${API_USER} "$(openssl passwd -6 "${API_PASSWORD}")"
[ -n "${SHEEP_API_PASSWORD}" ] ||
    echo "admin API: user ${API_USER}, password ${API_PASSWORD}"
if [ "${tls}" ]; then
    echo "TLS: keep SHEEP_TLS set when (re)starting sheep containers with"
    echo "docker compose, and use dog on this host with:"
    echo "  export SHEEP_TLS=1"
    echo "  export SHEEPDOG_DOG_TLS_CA=${SHEEPDOG_DOG_TLS_CA}"
    echo "  export SHEEPDOG_DOG_TLS_CERT=${SHEEPDOG_DOG_TLS_CERT}"
    echo "  export SHEEPDOG_DOG_TLS_KEY=${SHEEPDOG_DOG_TLS_KEY}"
fi
[ "${format_only}" ] && exit 0
api POST /acls '{"name": "nqn.subsys-1"}'
api POST /vdis '{"name": "nqn.ns-1", "size": "512M"}'
api POST /acls/nqn.subsys-1/vdis '{"vdi": "nqn.ns-1"}'
api POST /acls/nqn.subsys-1/members \
    "$(jq -cn --arg m "$(cat /etc/nvme/hostnqn)" '{member: $m}')"
api GET /acls | jq

