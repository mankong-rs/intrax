# intrax 多阶段构建。构建阶段需要 Node（前端由 build.rs 自动构建）。
FROM rust:1-slim AS build
RUN apt-get update \
  && apt-get install -y --no-install-recommends nodejs npm pkg-config cmake \
  && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p intrax-server -p intrax-client

FROM debian:bookworm-slim
RUN useradd -r -u 10001 -m intrax
COPY --from=build /src/target/release/intrax-server /usr/local/bin/
COPY --from=build /src/target/release/intrax-client /usr/local/bin/
USER intrax
WORKDIR /home/intrax
ENTRYPOINT ["intrax-server"]
