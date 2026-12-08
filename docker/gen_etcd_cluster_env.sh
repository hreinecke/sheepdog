#!/bin/bash

gen_mac_address() {
    ipaddr=$1

    OUI=0x0cfd37
    p1=$(( ($OUI >> 16) & 0xff ))
    p2=$(( ($OUI >>  8) & 0xff ))
    p3=$(( $OUI & 0xff ))
    p4=$(echo $ipaddr | cut -f 2 -d .)
    p5=$(echo $ipaddr | cut -f 3 -d .)
    p6=$(echo $ipaddr | cut -f 4 -d .)
    printf "%02x:%02X:%02X:%02X:%02X:%02X" $p1 $p2 $p3 $p4 $p5 $p6
}

NUM_NODES=$1
NETWORK="192.168.122"
ETCD_IP_OFFSET=10
SHEEP_IP_OFFSET=100

echo "CLUSTER_STATE=new"
echo "CLUSTER_TOKEN=etcd-cluster"
echo "CLUSTER_IP=${NETWORK}.0/24"
echo "SHEEP_VNODES="
echo "VALGRIND="
echo "SHEEP_ZONE="
echo "SHEEP_JOURNAL="
echo "SHEEP_OPTIONS=optimized"
echo "SHEEP_STORE=/var/lib/sheep"
echo "SHEEP_BASE_DIR=\${SHEEP_STORE}"
echo "STORE=\${SHEEP_STORE}"
echo "SHEEP_LOGGING=level=notice,dst=stdout"
echo "SHEEP_TRANSPORT=tcp"
# etcd lease TTL in seconds; the lease is refreshed every TTL/2, so a
# crashed or stalled sheep is removed TTL/2 to TTL seconds after it stopped
echo "SHEEP_ETCD_TTL=10"

for i in $(seq ${NUM_NODES}); do
    node=$(( $i - 1 ))
    IP=$(( $node + $ETCD_IP_OFFSET ))
    MAC=$(gen_mac_address ${NETWORK}.${IP})
    echo "NODE${node}_NAME=etcd${node}"
    echo "NODE${node}_IP=${NETWORK}.${IP}"
    echo "NODE${node}_MAC=${MAC}"
done

for i in $(seq ${NUM_NODES}); do
    node=$(( $i - 1 ))
    IP=$(( $node + $SHEEP_IP_OFFSET ))
    MAC=$(gen_mac_address ${NETWORK}.${IP})
    echo "SHEEP${node}_NAME=sheep${node}"
    echo "SHEEP${node}_IP=${NETWORK}.${IP}"
    echo "SHEEP${node}_MAC=${MAC}"
done
