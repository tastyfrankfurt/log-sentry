FROM rust:1.101.0-alpine@sha256:8d4d01b8a90fa378730b35ca7a07c6dae02c95a3b4ca5e4905807206f26ae997 AS build
RUN apk add --no-cache build-base cmake perl
RUN cargo install cargo-auditable --version 0.7.8 --locked
WORKDIR /src
COPY . .
RUN cargo auditable build --release --locked --package sentry-cli && mkdir /state /alerts /rules

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /src/target/release/sentry-cli /sentry-cli
COPY --from=build --chown=65532:65532 /state /state
COPY --from=build --chown=65532:65532 /alerts /alerts
# The control service reads the lists of the rules service here.
COPY --from=build --chown=65532:65532 /rules /rules
COPY context /context
ENV LOG_SENTRY_CONTEXT=/context
ENTRYPOINT ["/sentry-cli"]
CMD ["health"]
