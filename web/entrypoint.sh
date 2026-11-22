#!/bin/sh
# 第一次启动时生成一张自签证书，并一直留在 /app/cert。浏览器要手动信任它。
set -eu
cert=${TCPCHAT_CERT:-/app/cert/cert.pem}
key=${TCPCHAT_KEY:-/app/cert/key.pem}
mkdir -p "$(dirname "$cert")"
if [ ! -s "$cert" ] || [ ! -s "$key" ]; then
    openssl req -x509 -newkey rsa:2048 \
        -keyout "$key" -out "$cert" -days 3650 -nodes \
        -subj "/CN=tcpchat" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
fi
export TCPCHAT_CERT="$cert"
export TCPCHAT_KEY="$key"
exec webgw
