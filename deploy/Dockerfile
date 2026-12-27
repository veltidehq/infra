# The image of Infra: the server and the built interface.
FROM node:26.13.1-trixie-slim@sha256:abe7e5a82b61a8ef67b315b85497c9e65173387ccf2f4a029248184b8e020be5 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web ./
RUN npm run build

FROM rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS server
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY protocol protocol
COPY agent agent
COPY server server
# The caches make a second build fast. A cache is not part of the image, so the program is copied out of it.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --package infra-server \
    && cp target/release/infra-server /infra-server

# The dev container of `mise run dev`; okteto.yaml gives its command and copies the sources into it.
FROM rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS dev
RUN cargo install cargo-watch --version 8.5.3 --locked
ENV CARGO_TARGET_DIR=/var/cache/infra/target
WORKDIR /usr/src/infra

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=server /infra-server /infra-server
COPY --from=web /src/web/build /web
ENV INFRA_LISTEN=0.0.0.0:8080 INFRA_AGENT_LISTEN=0.0.0.0:8443 INFRA_WEB_DIR=/web
EXPOSE 8080 8443
ENTRYPOINT ["/infra-server"]
