# picket-provider-run (#324): one download or lookup module run on its own, its history kept in
# SQLite on the /data volume. No image is published; build it from the root of a Picket checkout:
#
#   docker build -f packaging/docker/provider-run/Dockerfile -t picket-provider-run .
#
# That image has the built-in modules. For a runner with your own module (README, "Your own
# module"), build from your repository's root, with Picket checked out in it, naming your runner's
# manifest and binary:
#
#   docker build -f picket/packaging/docker/provider-run/Dockerfile \
#       --build-arg MANIFEST=runner/Cargo.toml --build-arg BIN=my-runner -t my-runner .
#
# Run it with a volume for the database and the configuration (owned by the image's user, UID and
# GID 7444, below):
#
#   docker run -d -v provider-data:/data -e PICKET_SECRET_API_KEY=... picket-provider-run \
#       collect --module http --config /data/cfg.json --db /data/example.sqlite --every 1h

FROM docker.io/library/rust:1.100.1-slim-trixie@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819 AS build
WORKDIR /src
COPY . .
ARG MANIFEST=apps/picket-provider-run/Cargo.toml
ARG BIN=picket-provider-run
ENV CARGO_TARGET_DIR=/target
RUN cargo build --release --locked --manifest-path "${MANIFEST}" --bin "${BIN}" \
 && install -D -m 0755 "/target/release/${BIN}" /out/picket-provider-run

FROM docker.io/library/debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# The security fixes released since the base image was built.
RUN apt-get update \
 && apt-get upgrade -y \
 && rm -rf /var/lib/apt/lists/*
# A fixed UID/GID, so the volume's owner is the same across rebuilds.
ARG UID=7444
ARG GID=7444
RUN groupadd --system --gid "${GID}" picket \
 && useradd --system --uid "${UID}" --gid "${GID}" --home-dir /data --no-create-home \
        --shell /usr/sbin/nologin picket \
 && install -d -o picket -g picket -m 0750 /data
COPY --from=build /out/picket-provider-run /usr/local/bin/picket-provider-run
USER ${UID}:${GID}
WORKDIR /data
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/picket-provider-run"]
CMD ["--help"]
