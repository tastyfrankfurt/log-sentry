FROM rust:1.100.1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build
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
