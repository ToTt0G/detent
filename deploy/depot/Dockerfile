# Detent depot: build the server, run it as a non-root user with one /data
# volume. See docs/DEPOT.md, "Running it". Build from the repository root:
#   docker build -f deploy/depot/Dockerfile .
# (deploy/depot/compose.yaml does this).

FROM rust:1.100-bookworm AS build
# Parallel compile jobs. The build also runs at the lowest CPU priority, so a
# shared server stays responsive.
ARG CARGO_BUILD_JOBS=2
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
# aws-lc-sys (TLS for the SDIO torrent client) builds C with cmake.
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
# The toolchain file pins this same release but also asks for the Windows
# target and extra components, which the server build does not need.
RUN rm -f rust-toolchain.toml
RUN --mount=type=cache,id=detent-depot-cargo,target=/usr/local/cargo/registry \
    --mount=type=cache,id=detent-depot-target,target=/src/target \
    nice -n 19 cargo build --release --locked -p detent-depot --bin detent-depot \
    && install -m 0755 target/release/detent-depot /usr/local/bin/detent-depot

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --user-group --home-dir /data --no-create-home \
       --shell /usr/sbin/nologin depot \
    && mkdir /data && chown depot:depot /data
COPY --from=build /usr/local/bin/detent-depot /usr/local/bin/detent-depot
# Inside the container the depot listens on every interface: who can reach
# it is decided outside (a reverse proxy's network, or the host address the
# port is published on). Every request needs a device token or a status-page
# sign-in either way. DETENT_DEPOT_URL is the address PCs use.
ENV DETENT_DEPOT_DATA=/data \
    DETENT_DEPOT_BIND=0.0.0.0 \
    DETENT_DEPOT_ALLOW_ANY_ADDRESS=true
USER depot
VOLUME /data
# 8740: the API and status page. 8741: torrent peers (depot.toml [torrent]).
EXPOSE 8740 8741/tcp 8741/udp
ENTRYPOINT ["detent-depot"]
CMD ["serve"]
