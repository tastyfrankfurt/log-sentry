FROM rust:1.101.0-alpine@sha256:8d4d01b8a90fa378730b35ca7a07c6dae02c95a3b4ca5e4905807206f26ae997 AS build
RUN apk add --no-cache build-base cmake perl
RUN cargo install cargo-auditable --version 0.7.8 --locked
WORKDIR /src
COPY . .
RUN cargo auditable build --release --locked --package sentry-cli && mkdir /state /alerts /rules

# What both images below contain.
FROM scratch AS files
COPY --from=build /src/target/release/sentry-cli /sentry-cli
COPY --from=build --chown=65532:65532 /state /state
COPY --from=build --chown=65532:65532 /alerts /alerts
# The control service reads the lists of the rules service here.
COPY --from=build --chown=65532:65532 /rules /rules
COPY context /context

# The same program with a shell and tools, for finding problems. Only built with
# "--target debug".
FROM chainguard/wolfi-base:latest@sha256:74d536b01031e1db25591bbad60e580f3cd971931b0137514156327da6b1ab3b AS debug
RUN apk add --no-cache bind-tools curl jq openssl
COPY --from=files / /
USER 65532:65532
WORKDIR /home/nonroot
ENV LOG_SENTRY_CONTEXT=/context
ENTRYPOINT ["/sentry-cli"]
CMD ["health"]

# The normal image. It has no shell or package manager, and it has to stay last,
# because that makes it the default.
FROM chainguard/static:latest@sha256:9616212efb30553fb3426d2ce6dc82ff0c0199b209052683a76401331b654b80 AS runtime
COPY --from=files / /
USER 65532:65532
WORKDIR /home/nonroot
ENV LOG_SENTRY_CONTEXT=/context
ENTRYPOINT ["/sentry-cli"]
CMD ["health"]
