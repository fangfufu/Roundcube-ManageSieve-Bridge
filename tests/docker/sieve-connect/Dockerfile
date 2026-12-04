FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        sieve-connect \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["sieve-connect"]
