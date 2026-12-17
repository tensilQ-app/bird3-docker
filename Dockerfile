# syntax=docker/dockerfile:1
FROM alpine:3.24 AS build
ARG BIRD_VERSION
ARG BIRD_SHA256
RUN apk upgrade --no-cache && apk add --no-cache \
    build-base autoconf automake bison flex m4 pkgconf readline-dev ncurses-dev \
    libssh-dev openssl-dev linux-headers python3
# Ensure Alpine's compile-time hardening remains active without LTO.
RUN printf '#include <string.h>\n#if !defined(_FORTIFY_SOURCE) || _FORTIFY_SOURCE < 1\n#error Fortify must remain enabled\n#endif\n' | \
    cc -O2 -x c -fsyntax-only -
WORKDIR /src
COPY bird.tar.gz /tmp/bird.tar.gz
RUN test -n "$BIRD_VERSION" && test -n "$BIRD_SHA256" && \
    echo "$BIRD_SHA256  /tmp/bird.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/bird.tar.gz --strip-components=1 && \
    test "$(cat VERSION)" = "$BIRD_VERSION" && \
    autoreconf -fi && \
    ./configure --prefix=/usr --sysconfdir=/etc/bird --localstatedir=/var --enable-libssh --disable-lto && \
    make -j"$(nproc)" && make DESTDIR=/out install && \
    strip /out/usr/sbin/bird /out/usr/sbin/birdc /out/usr/sbin/birdcl && \
    mkdir -p /out/usr/share/licenses/bird && \
    cp /src/README /src/proto/bmp/LICENSE /out/usr/share/licenses/bird/

FROM alpine:3.24 AS runtime
ARG BIRD_VERSION
ARG BIRD_SHA256
ARG BIRD_COMMIT
ARG BUILD_INPUTS
ARG IMAGE_VERSION=${BIRD_VERSION}
ARG REVISION
ARG CREATED
RUN mkdir -p /usr/share/bird/inventory && \
    cp /lib/apk/db/installed /usr/share/bird/inventory/base-installed && \
    cp /etc/alpine-release /usr/share/bird/inventory/alpine-release && \
    apk --print-arch > /usr/share/bird/inventory/architecture
RUN apk upgrade --no-cache && apk add --no-cache \
    readline ncurses-libs libssh ca-certificates && mkdir -p /etc/bird /run/bird && \
    cp /lib/apk/db/installed /usr/share/bird/inventory/runtime-installed
COPY --from=build /out/usr/sbin/ /usr/sbin/
COPY --from=build /out/usr/share/licenses/ /usr/share/licenses/
COPY bird.tar.gz /usr/share/bird/source.tar.gz
COPY Dockerfile /usr/share/bird/Dockerfile
COPY licenses/ /usr/share/licenses/common/
COPY LICENSE /usr/share/licenses/bird3-docker/LICENSE
# Do not copy the example routing configuration installed by upstream.
LABEL org.opencontainers.image.authors="tensilQ-app <info@tensilq.app>" \
      org.opencontainers.image.vendor="tensilQ.app" \
      org.opencontainers.image.url="https://tensilq.app" \
      org.opencontainers.image.title="BIRD 3" \
      org.opencontainers.image.description="Unofficial BIRD 3 built from signature-verified CZ.NIC sources" \
      org.opencontainers.image.source="https://github.com/tensilQ-app/bird3-docker" \
      org.opencontainers.image.version="$IMAGE_VERSION" \
      org.opencontainers.image.revision="$REVISION" \
      org.opencontainers.image.created="$CREATED" \
      org.opencontainers.image.documentation="https://github.com/tensilQ-app/bird3-docker/releases/tag/$IMAGE_VERSION" \
      cz.nic.bird.version="$BIRD_VERSION" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      app.tensilq.bird.sources="ghcr.io/tensilq-app/bird3:sources-$IMAGE_VERSION" \
      app.tensilq.bird.build-inputs="$BUILD_INPUTS" \
      cz.nic.bird.source.commit="$BIRD_COMMIT" \
      cz.nic.bird.source.sha256="$BIRD_SHA256"
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/sbin/bird"]
CMD ["-d", "-c", "/etc/bird/bird.conf", "-s", "/run/bird/bird.ctl"]

# Legal material is collected separately; no Python or dependency sources enter runtime.
FROM build AS legal
COPY --from=runtime /usr/share/bird/inventory/ /inventory/
COPY scripts/collect-licenses.py /collect-licenses.py
RUN python3 /collect-licenses.py collect /inventory --output /legal --bird /tmp/bird.tar.gz
COPY bird.tar.gz Dockerfile .dockerignore LICENSE source.json /legal/sources/bird3-docker/
COPY licenses/ /legal/sources/bird3-docker/licenses/
COPY scripts/ /legal/sources/bird3-docker/scripts/
COPY licenses/ /legal/notices/common/
RUN cp -a /legal/notices /legal/sources/notices && \
    python3 /collect-licenses.py seal /legal/sources && \
    mkdir -p /legal/runtime-notices && \
    cp /legal/notices/inventory.json /legal/runtime-notices/inventory.json && \
    tar -czf /legal/runtime-notices/notices.tar.gz -C /legal/notices .

# Non-executable companion: exact corresponding source, patches and build recipes.
FROM scratch AS sources
ARG IMAGE_VERSION
ARG REVISION
COPY --from=legal /legal/sources/ /sources/
LABEL org.opencontainers.image.source="https://github.com/tensilQ-app/bird3-docker" \
      org.opencontainers.image.version="$IMAGE_VERSION" \
      org.opencontainers.image.revision="$REVISION" \
      org.opencontainers.image.description="Corresponding sources and notices for the matching BIRD image revision"

FROM runtime AS image
COPY --from=legal /legal/runtime-notices/ /usr/share/licenses/dependencies/
