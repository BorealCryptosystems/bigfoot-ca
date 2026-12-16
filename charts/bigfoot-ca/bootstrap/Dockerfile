# Copyright 2026 BorealCryptosystems
# SPDX-License-Identifier: Apache-2.0

FROM golang:alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder

WORKDIR /src
COPY . .
RUN apk add --no-cache git make
ENV GOTOOLCHAIN=go1.27.4
RUN cd cli && CGO_ENABLED=0 go build -o /out/bigfoot ./cmd/bigfoot

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache bash ca-certificates kubectl \
    && addgroup -S bigfoot \
    && adduser -S -G bigfoot -h /home/bigfoot bigfoot \
    && mkdir -p /home/bigfoot \
    && chown bigfoot:bigfoot /home/bigfoot
COPY --from=builder /out/bigfoot /usr/local/bin/bigfoot
USER bigfoot
ENV BIGFOOTPATH=/home/bigfoot
WORKDIR /home/bigfoot
