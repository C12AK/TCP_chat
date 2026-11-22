# 测试镜像。只编译并运行单元测试和集成测试，不包含窗口客户端和网页端。
# 集成测试会在容器里自己启动一份 srv，和正在对外服务的那份无关。

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends g++-13 make libssl-dev libsqlite3-0 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Makefile ./
COPY common ./common
COPY server ./server
COPY tests ./tests
RUN set -eu; \
    lib=$(find /usr/lib -name 'libsqlite3.so.0' | head -n 1); \
    test -n "$lib"; \
    make -j"$(nproc)" all test SQLITE_LIB="$lib"

CMD ["sh", "-c", "./tests/unit_tests && ./tests/integration_tests"]
