FROM node:22.11.0-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
USER node
# The orchestrator checks health in this example.
HEALTHCHECK NONE
CMD ["node", "server.js"]
