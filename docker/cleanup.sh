#!/bin/bash

ENV="etcd-cluster.env"
ETCD="etcd-cluster.yaml"
SHEEP="sheep-cluster.yaml"

eval $(grep -E '^(SHEEP_STORE|STORE)=' $ENV)

docker compose --env-file $ENV -f $SHEEP down
for vol in $(docker volume ls --filter Name=sheepdog-etcd_sheep | tail -n +2 | cut -b 11-); do
    docker volume rm $vol
done
# sheepN-data volumes just bind-mount ${STORE}/<node> from the host, so
# removing them only drops docker's own metadata -- the store content
# itself survives on disk and makes the next run find a non-empty store.
# Sheep ran as root inside the container and owns these files, so wipe
# them from a throwaway container rather than requiring host-side sudo.
if [[ -d ${STORE} ]]; then
    echo 'rm -rf /store/[0-9] /store/[0-9][0-9]' | \
	docker run -i --rm --volume ${STORE}:/store busybox 2> /dev/null
fi
if docker ps --filter name=sheepdog-etcd-etcd0-1 --format '{{.Names}}' | grep -q .; then
    docker exec sheepdog-etcd-etcd0-1 etcdctl del --prefix sheepdog
fi
