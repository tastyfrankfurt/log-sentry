FROM rust:1.100.0-alpine@sha256:8d0e82abfdf9a38071e07cabc5afba4ddbe077631a80e4e742a760c38beadc33 AS build
RUN apk add --no-cache build-base cmake perl
RUN cargo install cargo-auditable --version 0.7.8 --locked
WORKDIR /src
COPY . .
RUN cargo auditable build --release --locked --package sentry-cli && mkdir /state

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /src/target/release/sentry-cli /sentry-cli
COPY --from=build --chown=65532:65532 /state /state
ENTRYPOINT ["/sentry-cli"]
CMD ["health"]
