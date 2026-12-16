#!/bin/bash

NUM_NODES=$1

CLUSTER_STRING=""
for i in $(seq ${NUM_NODES}); do
    node=$(( $i - 1 ))
    if (( $node != 0 )); then
	CLUSTER_STRING="${CLUSTER_STRING},"
    fi
    CLUSTER_STRING="${CLUSTER_STRING}\${NODE${node}_NAME}=http://\${NODE${node}_IP}:2380"
done

cat <<EOF
name: sheepdog-etcd
services:
  sheep:
    image: sheepdog
    build:
      context: ../
      dockerfile: Dockerfile.sheepdog
    command: echo sheep container ready
EOF

# Setting SHEEP_TLS enables TLS for the sheep protocol, with ca.pem,
# cert.pem and key.pem in the tls directory below the sheep base directory,
# see start_cluster.sh.
for i in $(seq ${NUM_NODES}); do
    node=$(( $i - 1 ))
    port=$(( $node + 7000 ))
    http_port=$(( $node + 8000 ))
    disc_port=$(( $node + 9000 ))
    echo "  sheep${node}:"
    echo "    image: sheepdog"
    echo "    hostname: \${SHEEP${node}_NAME}"
    echo "    mac_address: \${SHEEP${node}_MAC}"
    echo "    init: true"
    echo "    security_opt:"
    echo "      - seccomp=unconfined"
    echo "    networks:"
    echo "      etcd-br:"
    echo "        ipv4_address: \${SHEEP${node}_IP}"
    echo "      sheep-br:"
    echo "    volumes:"
    echo "      - sheep${node}-data:\${SHEEP_STORE}"
    echo "    ports:"
    echo "      - \"127.0.0.1:${port}:7000\""
    echo "      - \"127.0.0.1:${http_port}:8000\""
    echo "      - \"127.0.0.1:${disc_port}:${disc_port}\""
    echo "    environment:"
    echo "      - SHEEP_CLUSTER_DRIVER=etcd:\${NODE${node}_IP},timeout=\${SHEEP_ETCD_TTL:-10}"
    echo "      - SHEEP_LOGGING=\${SHEEP_LOGGING}"
    echo "      - SHEEP_BASE_DIR=\${SHEEP_BASE_DIR}"
    echo "      - SHEEP_ADDR=\${SHEEP${node}_IP}"
    echo "      - SHEEP_VNODES=\${SHEEP_VNODES}"
    echo "      - SHEEP_ZONE=\${SHEEP_ZONE:-${node}}"
    echo "      - SHEEP_JOURNAL=\${SHEEP_JOURNAL}"
    echo "      - SHEEP_OPTIONS=\${SHEEP_OPTIONS}"
    echo "      - SHEEP_TRANSPORT=\${SHEEP_TRANSPORT}"
    echo "      - SHEEP_TRADDR=127.0.0.1"
    echo "      - SHEEP_TRSVCID=${disc_port}"
    echo "      - SHEEP_HTTP=host=0.0.0.0,port=8000,swift,s3,api"
    echo "      - SHEEP_TLS_CA=\${SHEEP_TLS:+\${SHEEP_BASE_DIR}/tls/ca.pem}"
    echo "      - SHEEP_TLS_CERT=\${SHEEP_TLS:+\${SHEEP_BASE_DIR}/tls/cert.pem}"
    echo "      - SHEEP_TLS_KEY=\${SHEEP_TLS:+\${SHEEP_BASE_DIR}/tls/key.pem}"
    echo "      - VALGRIND=\${VALGRIND}"
    echo "    command: \${VALGRIND} /usr/sbin/sheep -f"
done

# nginx serving the KV/S3 interface of the sheep (nginx.conf): it runs in
# the host network namespace, so that its 'fastcgi_pass 127.0.0.1:800N'
# reaches the HTTP port of sheepN published on the host, and serves it on
# port 80+N there.
cat <<EOF
  nginx:
    image: nginx
    network_mode: host
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
EOF

echo
echo "volumes:"
for i in $(seq ${NUM_NODES}); do
    node=$(( $i - 1 ))
    echo "  sheep${node}-data:"
    echo "    driver: local"
    echo "    driver_opts:"
    echo "      type: none"
    echo "      o: bind"
    echo "      device: \${STORE}/${node}"
done

cat <<EOF

networks:
  etcd-br:
    external: true
    name: "etcd-internal"
  sheep-br:
    driver: bridge
EOF
