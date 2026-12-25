# Dunree container image, single architecture, built from this folder:
#
#   cp -r ../src ./src && docker build -t dunree:local . ; rm -rf ./src
#
# The multi-architecture image (linux/amd64, linux/arm64, ...; what a release would publish) is
# packaging/container/Dockerfile, built from the repository root. Both have the same layout,
# environment variables, ports, labels and health check. See README.md in this folder.

## Build Dunree
# Base images are pinned by digest (tag kept for people; looked up 2026-12-13 with the registry API).
# To update: fetch the digest of the new tag, change both, and rebuild.
FROM docker.io/library/golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build-dunree
RUN mkdir -p /opt/dunree/source/ &&\
    mkdir -p /usr/local/bin/

# If you build it yourself, you will need to add the src directory into the docker directory.
COPY ./src/ /opt/dunree/source/

WORKDIR /opt/dunree/source/

# No `go mod tidy` here: it rewrites go.mod/go.sum from whatever the network offers today and made builds
# differ from run to run. The copied go.mod and go.sum are what gets built.
RUN go build -trimpath -o /usr/local/bin/dunree &&\
    chmod 755 /usr/local/bin/dunree


## Build ZeroTier
FROM docker.io/library/rust:1.79-alpine@sha256:cc9b42c44d37caccb8f7c366f19f5a41ca0f20f826fb043be073167308b6073d AS build-zerotier
RUN apk add --update --no-cache curl make gcc g++ linux-headers openssl-dev nano

RUN mkdir -p /opt/zerotier/source/ &&\
    mkdir -p /usr/local/bin/

WORKDIR /opt/zerotier/source/

# Version is pinned because newer versions don't work for whatever reason
# The tarball must match this SHA-256 (computed from the 1.10.6 tag download on 2026-12-13; the same bytes came
# from codeload.github.com and github.com/.../archive).
RUN curl -Lo ZeroTierOne.tar.gz https://codeload.github.com/zerotier/ZeroTierOne/tar.gz/refs/tags/1.10.6 &&\
    echo "3f0b59e0c290b18b93fddee1f7b927209538d84a88343b2f3ac61a6bf3c87910  ZeroTierOne.tar.gz" | sha256sum -c - &&\
    tar -xzvf ZeroTierOne.tar.gz &&\
    cd ZeroTierOne-*/zeroidc &&\
    cargo update -p getrandom &&\
    cd .. &&\
    make -f make-linux.mk &&\
    mv ./zerotier-one /usr/local/bin/zerotier-one &&\
    chmod 755 /usr/local/bin/zerotier-one


## Main
FROM docker.io/library/alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --update --no-cache tzdata python3 netcat-openbsd libressl-dev ca-certificates libc6-compat libstdc++ &&\
    rm -rf /var/cache/apk/* /tmp/* # Simple cleanup (apk itself is removed after the user is set up below)

COPY --chmod=700 ./entrypoint.py /opt/dunree/

COPY --from=build-zerotier /usr/local/bin/zerotier-one /usr/local/bin/zerotier-one
COPY --from=build-dunree /usr/local/bin/dunree /usr/local/bin/dunree
# Licence, attribution and the notices of bundled components (the same files the About page serves).
COPY --from=build-dunree /opt/dunree/source/web/legal/ /usr/share/doc/dunree/

# Old names keep working: compose files and volumes of existing containers use /opt/zoraxy/... and "zoraxy".
RUN mkdir -p /opt/dunree/config/ /opt/dunree/plugin/ &&\
    ln -s /opt/dunree /opt/zoraxy &&\
    ln -s dunree /usr/local/bin/zoraxy &&\
    echo "tun" | tee -a /etc/modules # For ZeroTier

# Unprivileged user. The entry script starts as root only to update the CA certificates and to give an
# older root-owned volume to this user once, then runs Dunree as "dunree" (RUN_AS=root keeps the old way).
# The file capability lets the program bind ports 80 and 443 without root (the default Docker
# capability set includes NET_BIND_SERVICE; a compose file that drops ALL capabilities must add it back).
RUN apk add --no-cache libcap-setcap &&\
    addgroup -S -g 10001 dunree &&\
    adduser -S -D -H -u 10001 -G dunree -h /opt/dunree dunree &&\
    setcap cap_net_bind_service=+ep /usr/local/bin/dunree &&\
    apk del libcap-setcap &&\
    rm -rf /sbin/apk /var/cache/apk/*
RUN chown -R dunree:dunree /opt/dunree/config/ /opt/dunree/plugin/

WORKDIR /opt/dunree/config/

ENV TZ="Etc/UTC"
ENV ZEROTIER="false"

ENV AUTORENEW="86400"
ENV CFGUPGRADE="true"
ENV DB="auto"
ENV DOCKER="true"
ENV EARLYRENEW="30"
ENV ENABLELOG="true"
ENV FASTGEOIP="false"
ENV MDNS="true"
ENV MDNSNAME="''"
ENV NOAUTH="false"
ENV NOAUTH_UNSAFE_OK="false"
ENV PLUGIN="/opt/dunree/plugin/"
ENV PORT="8000"
ENV RUN_AS="dunree"
ENV SSHLB="false"
ENV UPDATE_GEOIP="false"
ENV VERSION="false"
# empty: a new installation serves the admin page over https, an existing config volume keeps what it had
ENV WEBUI_TLS=""
ENV WEBROOT="./www"

VOLUME [ "/opt/dunree/config/" ]

LABEL org.opencontainers.image.title="Dunree" \
      org.opencontainers.image.description="Reverse proxy and web gateway" \
      org.opencontainers.image.vendor="Foley IT" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      ie.foleyit.dunree.container-identifier="Dunree" \
      ie.foleyit.dunree.based-on="Zoraxy v3.3.6 by tobychui and imuslab (AGPL-3.0); independent derivative, not endorsed by them"
# Kept, with its value: the container picker of the admin interface (and of older builds that look
# at this container from outside) recognises the proxy's own container by this label.
LABEL com.imuslab.zoraxy.container-identifier="Zoraxy"

EXPOSE 80 443 443/udp 8000

ENTRYPOINT [ "python3", "-u", "/opt/dunree/entrypoint.py" ]

# Healthy = the admin port accepts a TCP connection. It is a TCP check on purpose: it works with and
# without -webui_tls and needs no credentials. It does not prove that the proxy ports are bound.
HEALTHCHECK --start-period=5s --interval=15s --timeout=5s --retries=3 CMD nc -vz 127.0.0.1 $PORT || exit 1

