# Local image. Not published to a registry by this repository.
#   docker build -t vigilsutra .
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/scan:ro" -v "$PWD/out:/out" vigilsutra audit /scan
# Reports are written to ./out/vigilsutra-report and only their owner can read them.
FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS build
WORKDIR /build
COPY package.json package-lock.json tsconfig.json ./
COPY src ./src
RUN npm ci --ignore-scripts && npm run build

FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
WORKDIR /opt/vigilsutra
COPY package.json LICENSE NOTICE ./
COPY --from=build /build/dist ./dist
COPY advisories ./advisories
COPY intel ./intel
COPY offline ./offline
COPY agents ./agents
COPY policies ./policies
COPY schemas ./schemas
COPY templates ./templates
RUN mkdir /out && chown node:node /out
WORKDIR /out
USER node
# A command line tool that exits: there is no service to check.
HEALTHCHECK NONE
ENTRYPOINT ["node", "/opt/vigilsutra/dist/cli.js"]
CMD ["--help"]
