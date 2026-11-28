# syntax=docker/dockerfile:1

# Production image of the docs site: the static tree that bin/build-docs assembles, served by
# Caddy. The final image holds the Caddy binary, its Caddyfile and the tree, nothing else.
# (docker/pnpm is the development container of `pnpm dev`, see compose.yaml.)
#
# The build context is docs-site, the site has to be built before, from the repository root:
#   bin/build-docs
#   docker build -f docs-site/docker/production/Dockerfile -t phirewall-docs docs-site
#
# Run it with a read-only root filesystem, as any user: it listens on 8080, /healthz answers 200.
#   docker run --rm --read-only -p 8080:8080 phirewall-docs

# The Caddy binary of the target platform. This stage runs nothing, so a multi-platform build
# needs no emulation.
FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 AS caddy

# Checks on the build platform: the site is built and the Caddyfile is valid.
# hadolint ignore=DL3029
FROM --platform=$BUILDPLATFORM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 AS check
COPY . /context
# The binary of the official image has the file capability cap_net_bind_service, which a
# container started with --cap-drop=ALL cannot execute. Port 8080 does not need it: cp drops it.
COPY --from=caddy /usr/bin/caddy /tmp/caddy
RUN set -eu; \
    site=/context/docs/.vitepress/dist; \
    if [ ! -f "$site/index.html" ] || [ ! -f "$site/404.html" ]; then \
        echo "error: docs-site/docs/.vitepress/dist holds no built site." >&2; \
        echo "Run bin/build-docs from the repository root first (or pnpm run build in docs-site for the working tree only)." >&2; \
        exit 1; \
    fi; \
    caddy validate --config /context/docker/production/Caddyfile --adapter caddyfile; \
    mkdir /out; \
    cp /tmp/caddy /out/caddy

FROM scratch

ARG VERSION=dev
ARG REVISION=unknown
ARG SOURCE=https://github.com/flowd/phirewall-src

LABEL org.opencontainers.image.title="Phirewall documentation" \
      org.opencontainers.image.description="Documentation site of Phirewall, all release lines, served by Caddy" \
      org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="LGPL-3.0-or-later AND Apache-2.0"

COPY --from=check /out/caddy /usr/bin/caddy
COPY --from=check /context/docker/production/Caddyfile /etc/caddy/Caddyfile
COPY --from=check /context/docs/.vitepress/dist/ /srv/

USER 65532:65532
EXPOSE 8080
# No HEALTHCHECK: the image has no program that could run one. Probe GET /healthz on port 8080.
ENTRYPOINT ["/usr/bin/caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
