FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc-aarch64-linux-gnu \
    libc6-dev-arm64-cross \
    binutils-aarch64-linux-gnu \
    make \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /work
