# The image of Infra: the server, the built interface and Grype.
# NOTE: mise.toml has the same version of Grype for the tests.
FROM anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77 AS grype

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
# The last image has no shell to make a folder.
RUN mkdir /infra-data

# The dev container of `mise run dev`; okteto.yaml gives its command and copies the sources into it.
FROM rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS dev
RUN cargo install cargo-watch --version 8.5.3 --locked
COPY --from=grype /grype /usr/local/bin/grype
ENV CARGO_TARGET_DIR=/var/cache/infra/target
WORKDIR /usr/src/infra

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=server /infra-server /infra-server
COPY --from=web /src/web/build /web
COPY --from=grype /grype /grype
# A new volume gets the owner of this folder.
COPY --from=server --chown=nonroot:nonroot /infra-data /var/lib/infra-data
ENV INFRA_LISTEN=0.0.0.0:8080 INFRA_AGENT_LISTEN=0.0.0.0:8443 INFRA_WEB_DIR=/web \
    INFRA_GRYPE=/grype INFRA_DATA_DIR=/var/lib/infra-data
EXPOSE 8080 8443
ENTRYPOINT ["/infra-server"]
