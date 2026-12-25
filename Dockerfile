# The toolchain version comes from rust-toolchain.toml, not from this tag.
FROM rust:1-slim-trixie AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked --package shsh-server \
    && mkdir /empty

# No shell and no package manager. The user is `nonroot`, with id 65532.
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /src/target/release/shsh-server /usr/local/bin/shsh-server
# New volumes take their owner from these directories.
COPY --from=build --chown=65532:65532 /empty /data
COPY --from=build --chown=65532:65532 /empty /secret
ENV SHSH_DATA_DIR=/data \
    SHSH_SECRET_FILE=/secret/deleted-usernames.key \
    SHSH_LISTEN=0.0.0.0:8080
USER 65532:65532
EXPOSE 8080
VOLUME ["/data", "/secret"]
ENTRYPOINT ["/usr/local/bin/shsh-server"]
