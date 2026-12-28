# picket-core in a container, interim (pipelines.md §10). No image is published; build it
# locally from a release .deb placed next to this file:
#
#   docker build --build-arg DEB=picket-core_<version>_amd64.deb -t picket-core:<version> .
#
# (Without --build-arg, the .deb is expected as picket-core.deb.)
#
# Use host networking to bind each service directly on the host. Behind
# a published port, also pass the host address clients use to init as --web-addresses, or the Host
# allowlist refuses it (README, "Reaching core through NAT or a port forward"). The data directory on the host must belong to the image's user (UID and
# GID 7443, below) before the first start, or init can't write to it:
#
#   install -d -o 7443 -g 7443 -m 0750 <dir>
#   docker run --rm --network host -v <dir>:/var/lib/picket-core picket-core:<version> \
#       init --data-dir /var/lib/picket-core
#   docker run -d --name picket-core --network host -v <dir>:/var/lib/picket-core --read-only \
#       --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --memory 2g \
#       --log-driver local --log-opt max-size=50m --log-opt max-file=5 \
#       --restart on-failure:5 picket-core:<version>
#
# After a clean reboot or a restart of the Docker daemon the container stays stopped: core exited
# with 0, and `on-failure` restarts only a failure. (`unless-stopped` would start it, but would also
# keep restarting a core that refuses to run, which the entry point stops by exiting 0.) Run
# `docker start picket-core`, or let the host do it whenever Docker starts: put this in
# /etc/systemd/system/picket-core-container.service, then `systemctl daemon-reload` and
# `systemctl enable picket-core-container.service`.
#
#   [Unit]
#   Description=Start the picket-core container
#   After=docker.service
#
#   [Service]
#   Type=oneshot
#   ExecStart=/usr/bin/docker start picket-core
#
#   [Install]
#   WantedBy=docker.service
#
# Core runs without capabilities here, so with host networking it can't bind a port below 1024: set
# to one, such as 443, it doesn't start. Allow it on the host first (Docker refuses `--sysctl net.*`
# with host networking). This lets every user on the host bind ports from that number up:
#
#   echo net.ipv4.ip_unprivileged_port_start=443 > /etc/sysctl.d/50-picket-core.conf
#   sysctl --system
#
# Core logs to stderr at `info`. Docker's default json-file driver never rotates, so the run above
# caps the container's log at 5 × 50 MiB; `--log-driver journald` hands it to the host's journal
# instead. A daemon-wide default in /etc/docker/daemon.json ("log-driver", "log-opts") works too.
FROM docker.io/library/debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

ARG DEB=picket-core.deb
# A fixed UID/GID, so the data directory's owner is the same across rebuilds.
ARG UID=7443
ARG GID=7443

RUN groupadd --system --gid "${GID}" picket-core \
 && useradd --system --uid "${UID}" --gid "${GID}" --home-dir /var/lib/picket-core --no-create-home \
        --shell /usr/sbin/nologin picket-core

COPY ${DEB} /tmp/picket-core.deb
# The upgrade adds the security fixes released since the base image was built.
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends /tmp/picket-core.deb \
 && rm -rf /var/lib/apt/lists/* /tmp/picket-core.deb \
 && install -d -o picket-core -g picket-core -m 0750 /var/lib/picket-core

COPY --chmod=0755 picket-core-container /usr/local/bin/picket-core-container

# As the systemd unit sets them: the allocator's settings, SQLite spills to the data disk.
# The host must be NTP-synced (pipelines.md §10), and the container can't read its sync state
# (no timesyncd flag, no timedatectl), so PICKET_CLOCK_SYNCED=1 states it: retention's
# wall-clock deletes run (README §2 Clocks). Files core creates are 0600 whatever the umask.
ENV MALLOC_ARENA_MAX=4 \
    MALLOC_MMAP_THRESHOLD_=1048576 \
    SQLITE_TMPDIR=/var/lib/picket-core/tmp \
    PICKET_CLOCK_SYNCED=1

USER ${UID}:${GID}
VOLUME ["/var/lib/picket-core"]
ENTRYPOINT ["/usr/local/bin/picket-core-container"]
CMD ["run", "--data-dir", "/var/lib/picket-core"]
