# Test fixture: four real OpenSSH servers (old, 10.2, 10.6, 10.7) plus a
# 10.7 client, all built from the official portable release tarballs.
FROM fedora:41

RUN dnf install -y --setopt=install_weak_deps=False \
      gcc make zlib-devel openssl-devel curl tar gzip findutils shadow-utils \
      procps-ng coreutils util-linux diffutils dash busybox \
    && dnf clean all

RUN useradd -r -M -d /var/empty -s /sbin/nologin sshd \
    && mkdir -p /var/empty /run/sshd \
    && useradd -m -s /bin/sh remote \
    && useradd -m -s /bin/sh local \
    && usermod -p '*' remote \
    && usermod -p '*' local

ARG VERSIONS="9.6p1 10.2p1 10.6p1 10.7p1"
RUN set -eux; \
    for v in $VERSIONS; do \
      cd /usr/src; \
      curl -fsSL -o "openssh-$v.tar.gz" "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-$v.tar.gz"; \
      tar -xzf "openssh-$v.tar.gz"; \
      cd "openssh-$v"; \
      ./configure --prefix="/opt/ssh/$v" --without-pam --with-privsep-path=/var/empty; \
      make -j"$(nproc)"; \
      make install; \
    done; \
    rm -rf /usr/src/openssh-* /usr/src/openssh-*.tar.gz

COPY run-e2e.sh /test/run-e2e.sh
RUN chmod 0755 /test/run-e2e.sh

WORKDIR /test
