# Local image. Not published to a registry by this repository.
#   docker build -t vigilsutra .
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/scan:ro" -v "$PWD/out:/out" vigilsutra audit /scan
# Reports are written to ./out/vigilsutra-report and only their owner can read them.
FROM node:26-bookworm-slim@sha256:0042e17d232a87a2cd485be1da7900fca4d10a4ad11b29e9285da1d2e54798c9 AS build
WORKDIR /build
COPY package.json package-lock.json tsconfig.json ./
COPY src ./src
RUN npm ci --ignore-scripts && npm run build

FROM node:26-bookworm-slim@sha256:0042e17d232a87a2cd485be1da7900fca4d10a4ad11b29e9285da1d2e54798c9
WORKDIR /opt/vigilsutra
COPY package.json LICENSE NOTICE ./
COPY --from=build /build/dist ./dist
COPY advisories ./advisories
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
