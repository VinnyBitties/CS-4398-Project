FROM node:24.14.1-bookworm-slim@sha256:b506e7321f176aae77317f99d67a24b272c1f09f1d10f1761f2773447d8da26c AS dependencies
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*
WORKDIR /app/backend
COPY backend/package*.json ./
RUN npm ci --omit=dev

FROM node:24.14.1-bookworm-slim@sha256:b506e7321f176aae77317f99d67a24b272c1f09f1d10f1761f2773447d8da26c
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates && rm -rf /var/lib/apt/lists/*
COPY llm-threat-intelligence/requirements.txt /tmp/llm-requirements.txt
COPY ML/requirements-unified.txt /tmp/unified-requirements.txt
RUN python3 -m venv /opt/llm && /opt/llm/bin/pip install --no-cache-dir -r /tmp/llm-requirements.txt -r /tmp/unified-requirements.txt
WORKDIR /app/backend
COPY --from=dependencies /app/backend/node_modules ./node_modules
COPY backend/package*.json ./
COPY backend/src ./src
COPY backend/scripts ./scripts
COPY backend/signatures ./signatures
COPY website /app/website
COPY llm-threat-intelligence /app/llm-threat-intelligence
COPY ML /app/ML
COPY malware_detection/managed_metadata.py /app/malware_detection/managed_metadata.py
COPY deploy /app/deploy
RUN chmod -R a+rX /app
ARG DEPLOYED_SHA
ARG RELEASE_ID
ARG RELEASE_ARCHIVE_SHA256
LABEL org.opencontainers.image.revision=$DEPLOYED_SHA
LABEL com.coinflipdefense.release=$RELEASE_ID com.coinflipdefense.archive-sha256=$RELEASE_ARCHIVE_SHA256
ENV NODE_ENV=production PYTHON_PATH=/opt/llm/bin/python PYTHONDONTWRITEBYTECODE=1 PORT=3000
USER 1000:1000
CMD ["node", "src/server.js"]
