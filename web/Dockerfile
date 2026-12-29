# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM node:22-alpine AS deps
RUN apk add --no-cache libc6-compat
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM --platform=$BUILDPLATFORM node:22-alpine AS builder
ARG BUILDARCH
ARG TARGETARCH
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ARG BISECT_API_INTERNAL_URL=http://api:8000
ENV BISECT_API_INTERNAL_URL=${BISECT_API_INTERNAL_URL} \
    NEXT_TELEMETRY_DISABLED=1
RUN npm run build \
    && test -f .next/standalone/node_modules/mermaid/dist/mermaid.core.mjs \
    && test -f .next/standalone/node_modules/mermaid/dist/index.js \
    && test -f .next/standalone/node_modules/mermaid/dist/generated/registry.gen.js \
    && if [ "$BUILDARCH" != "$TARGETARCH" ]; then \
         rm -rf .next/standalone/node_modules/@img/sharp-* .next/standalone/node_modules/@img/sharp-libvips-*; \
       fi

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0

RUN addgroup --system --gid 1001 nodejs \
    && adduser --system --uid 1001 nextjs

COPY --from=builder /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static

USER nextjs
EXPOSE 3000
CMD ["node", "server.js"]
