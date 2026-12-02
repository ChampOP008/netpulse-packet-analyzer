FROM node:22-alpine AS ui-builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM python:3.12-slim AS netpulse-cli
WORKDIR /opt/netpulse
COPY --from=ui-builder /app/dist ./dist
COPY engine ./engine
COPY tests ./tests
COPY scripts ./scripts
COPY pyproject.toml ./

ENTRYPOINT ["python3", "-m", "engine.netpulse"]
CMD ["inspect", "--anomalies-only"]
