#!/bin/bash -x

ENV="etcd-cluster.env"
SHEEP="sheep-cluster.yaml"
DOG=../dog/dog

if [ "$1" == "empty" ]; then
    format_only=1
fi

eval $(grep -E '^(SHEEP_STORE|STORE)=' $ENV)

# The sheepN-data volume bind-mounts ${STORE}/<node> from the host, but
# unlike a plain compose bind-mount, a named volume's bind driver_opts
# won't auto-create a missing source -- it just fails the 'up' below.
# ${STORE} defaults to /var/lib/sheep, which the invoking user typically
# can't create or write to directly, so create the node directories from
# a throwaway container instead -- dockerd itself runs as root and can
# always create its own bind-mount sources.
echo "mkdir -p /store/0 /store/1 /store/2 /store/3 /store/4" | \
    docker run -i --rm --volume ${STORE}:/store busybox

for node in $(seq 0 4); do
    docker compose --env-file ${ENV} -f ${SHEEP} up -d sheep${node}
done
# The users of the admin API, below /sheepdog/api (see nginx.conf)
if [ ! -f htpasswd ]; then
    API_USER=${SHEEP_API_USER:-admin}
    API_PASSWORD=${SHEEP_API_PASSWORD:-$(openssl rand -base64 12)}
    echo "${API_USER}:$(openssl passwd -apr1 "${API_PASSWORD}")" > htpasswd
    [ -n "${SHEEP_API_PASSWORD}" ] ||
	echo "admin API: user ${API_USER}, password ${API_PASSWORD}"
fi
# nginx serving the KV/S3 interface and the admin API of the sheep
docker compose --env-file ${ENV} -f ${SHEEP} up -d nginx

$DOG cluster format -l -U
[ "${format_only}" ] && exit 0
$DOG acl create nqn.subsys-1
$DOG vdi create nqn.ns-1 512M
$DOG vdi create nqn.ns-2 64M
$DOG acl add vdi nqn.subsys-1 nqn.ns-1
$DOG acl add vdi nqn.subsys-1 nqn.ns-2
$DOG acl add member nqn.subsys-1 $(cat /etc/nvme/hostnqn)
$DOG acl list -j | jq

