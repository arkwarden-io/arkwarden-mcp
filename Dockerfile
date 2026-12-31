# Streamable HTTP transport image. The stdio transport is normally spawned by an
# MCP client as the installed `arkwarden-mcp` command, so this image targets the
# hostable HTTP entrypoint.
#
# The base is pinned by digest, on the major CI tests (24), so a rebuild cannot pick up a
# different image under the same tag. Dependabot's docker ecosystem proposes the new digest.
# It is the Docker official image, pulled from AWS's mirror of it (same digests) because
# Docker Hub's token service has refused GitHub runners' anonymous pulls mid-release.
FROM public.ecr.aws/docker/library/node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5 AS build
WORKDIR /app
COPY package.json npm-shrinkwrap.json ./
RUN npm ci --ignore-scripts
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM public.ecr.aws/docker/library/node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5 AS runtime
ENV NODE_ENV=production
WORKDIR /app
COPY package.json npm-shrinkwrap.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY --from=build /app/dist ./dist
COPY LICENSE THIRD_PARTY_NOTICES.md ./

# Drop root.
USER node
EXPOSE 3010
# The server binds 127.0.0.1 by default (loopback only). To serve clients from
# outside the container, the operator must set ALL of:
#   ARKWARDEN_MCP_BIND_ADDRESS=0.0.0.0
#   ARKWARDEN_MCP_ALLOWED_ORIGINS=<comma-separated browser origins>
#   ARKWARDEN_MCP_TRUSTED_PROXY_HOPS=<reverse proxies in front, 1 on a platform proxy>
#     Never 0 behind a proxy: every client then shares the proxy's address, and the whole service is
#     capped at an eighth of its open sockets (64 with the default in-flight cap).
# The entrypoint refuses to boot if exposed (non-loopback) without an origin
# allow-list or the proxy count. The server holds no token: each client sends its own arkwarden
# token as the bearer on /mcp, and that token is what the Cloud is asked with.
# The healthcheck below hits 127.0.0.1 and works regardless of the bind address.
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3010)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "dist/http.js"]
