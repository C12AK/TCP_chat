# 服务端镜像。只编译 srv，不编译窗口客户端、网页端和测试。
# 前一段装编译器并编出程序，后一段只留下程序和运行库。
# 在哪台机器上构建，出来的就是那台机器的 CPU。云上是 x86，Mac 上是 ARM。

FROM ubuntu:24.04 AS build

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends g++-13 make libssl-dev libsqlite3-0 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Makefile ./
COPY common ./common
COPY server ./server
RUN set -eu; \
    lib=$(find /usr/lib -name 'libsqlite3.so.0' | head -n 1); \
    test -n "$lib"; \
    make -j"$(nproc)" SQLITE_LIB="$lib"

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3t64 libsqlite3-0 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /app/data /app/logs

WORKDIR /app
COPY --from=build /src/srv /app/srv
COPY sysparam.conf /app/sysparam.conf
EXPOSE 8080
VOLUME ["/app/data", "/app/logs"]
ENTRYPOINT ["/app/srv"]
CMD ["8080", "data/server.db"]
