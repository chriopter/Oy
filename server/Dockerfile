# The hub as a container: built with the pinned Rust release, run on a slim Debian with nothing but the binary.
# Build from the repository root:  docker build -f server/Dockerfile -t oy .
FROM rust:1.100.0-slim-trixie AS build
WORKDIR /yo
COPY . .
RUN cargo build --release --locked -p oy-hub --bin oy

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
# The hub runs as nobody and owns its data directory (a mounted volume keeps the owner of the host's directory).
RUN mkdir /data && chown 65534:65534 /data
COPY --from=build /yo/target/release/oy /usr/local/bin/oy
# The database lives in /data (a volume); the hub listens inside the container on 8080. Its server
# certificate (spec 4.1, `oy trust-root server`): mount the file and point YO_SERVER_CERT_FILE at it (docker run -e
# YO_SERVER_CERT_FILE=/run/secrets/server-cert …). The same way its groups' zkgroup params (spec 3.4, `oy zk new`),
# YO_ZK_PARAMS_FILE, and its OHTTP key (spec 4.1, `oy ohttp new`), YO_OHTTP_PQ_KEY_FILE: the apps' only way in.
ENV YO_DB=/data/yo-hub.sqlite YO_LISTEN=0.0.0.0:8080
VOLUME /data
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/oy"]
