# HiPe CrowdSec relay: the CrowdSec image (for its cscli, same version as the LAPI) plus Node.js and the relay.
# Build context: crowdsec-relay/. Run it next to the LAPI with the same /etc/crowdsec and /var/lib/crowdsec/data
# volumes (see README.md): cscli then reads the LAPI configuration and writes to its database.
#
# CROWDSEC_VERSION must match the LAPI: cscli writes to the database directly, with the schema of its own version.

ARG CROWDSEC_VERSION=v1.8.2
FROM crowdsecurity/crowdsec:${CROWDSEC_VERSION}

RUN apk add --no-cache nodejs

WORKDIR /relay
COPY package.json ./
COPY src ./src

ENV RELAY_PORT=8090 NODE_ENV=production
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -q --spider http://127.0.0.1:${RELAY_PORT}/health || exit 1
# The CrowdSec entrypoint would start the agent and the LAPI: the relay only needs cscli.
ENTRYPOINT ["node", "/relay/src/main.ts"]
