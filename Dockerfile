# This can be any Docker image that has strace and a shell
FROM ubuntu:24.04

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

# Pre-create Docker's init mount target so it does not appear as a sample change.
RUN apt-get update \
    && apt-get install -y --no-install-recommends strace curl ca-certificates python3 python3-venv python3-pip \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /work /sample /trace \
    && touch /usr/sbin/docker-init \
    && chown 65532:65532 /work /trace

LABEL io.docktell.analysis-image="1"
USER 65532:65532
WORKDIR /work
ENV HOME=/work
