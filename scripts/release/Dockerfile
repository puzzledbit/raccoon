FROM rust:1.89-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 nodejs pkg-config libssl-dev dpkg-dev desktop-file-utils xdg-utils zenity \
    && rm -rf /var/lib/apt/lists/*
RUN rustup toolchain install stable --profile minimal --component clippy,rustfmt \
    && cargo +stable install cargo-deny --locked --version 0.20.2
RUN useradd --create-home --uid 1000 release \
    && mkdir -p /work /cache/cargo /output \
    && chown -R release:release /work /cache /output
ENV CARGO_HOME=/cache/cargo
ENV RUSTUP_TOOLCHAIN=stable
ENV CARGO_BUILD_JOBS=2
USER release
WORKDIR /work
