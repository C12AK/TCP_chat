# 网页端镜像。只编译网关，不编译聊天服务端，也不跑测试。
# 网关提供 https 页面，并把浏览器的 /ws 原样转到聊天服务端。

FROM ubuntu:24.04 AS cpp

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends g++-13 libssl-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY gateway.cpp ./
RUN mkdir -p /out \
 && g++-13 -std=c++17 -O2 -Wno-deprecated-declarations -o /out/webgw gateway.cpp -lssl -lcrypto -pthread

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3t64 openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /app/static /app/cert

WORKDIR /app
COPY --from=cpp /out/webgw /usr/local/bin/webgw
COPY static /app/static
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 8081
ENTRYPOINT ["/entrypoint.sh"]
