# Streamable HTTP transport image. The stdio transport is normally spawned by an
# MCP client via `npx`, so this image targets the hostable HTTP entrypoint.
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json npm-shrinkwrap.json package-lock.json* ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM node:22-alpine AS runtime
ENV NODE_ENV=production
WORKDIR /app
COPY package.json npm-shrinkwrap.json package-lock.json* ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=build /app/dist ./dist

# Drop root.
USER node
EXPOSE 3010
# The server binds 127.0.0.1 by default (loopback only). To serve clients from
# outside the container, the operator must set BOTH:
#   INFRAWEAVER_MCP_BIND_ADDRESS=0.0.0.0
#   INFRAWEAVER_MCP_AUTH_TOKEN=<a strong random token>
# The entrypoint refuses to boot if exposed (non-loopback) without a token, since
# /mcp proxies infraweaver Cloud under this server's single org token. The
# healthcheck below hits 127.0.0.1 and works regardless of the bind address.
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3010)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "dist/http.js"]
