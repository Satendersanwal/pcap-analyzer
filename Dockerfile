# Stage 1: build the React UI into backend/static
FROM node:22-slim AS ui
WORKDIR /ui
COPY frontend/package.json ./
RUN npm install --no-audit --no-fund
COPY frontend/ ./
RUN node build.mjs

# Stage 2: Python app with tshark (used for TLS decryption with a key log)
FROM python:3.12-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY backend/requirements.txt backend/requirements-dev.txt backend/
RUN pip install --no-cache-dir -r backend/requirements-dev.txt
COPY backend/ backend/
COPY samples/ samples/
COPY --from=ui /backend/static backend/static
WORKDIR /app/backend
ENV DB_PATH=/data/analyses.db
RUN mkdir -p /data
EXPOSE 8080
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8080"]
