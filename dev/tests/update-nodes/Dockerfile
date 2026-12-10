# A node for update-nodes.py: systemd as on a server (polkit for Oy's user, python3 and curl for oy-deploy). BASE must
# have the glibc the new oy was built with: ubuntu:24.04 in CI, archlinux:base on an Arch machine.
ARG BASE=ubuntu:24.04
FROM ${BASE}
RUN if command -v pacman >/dev/null; then pacman -Syu --noconfirm --needed systemd polkit python curl; else \
  apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq systemd systemd-sysv dbus polkitd python3 \
  curl ca-certificates && rm -rf /var/lib/apt/lists/*; fi
STOPSIGNAL SIGRTMIN+3
# Mounts shared, as on a server: systemd hands a unit its credentials (Oy's keys) through one.
CMD ["sh", "-c", "mount --make-rshared / && exec /sbin/init"]
