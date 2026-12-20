FROM --platform=$BUILDPLATFORM golang:alpine AS builder

WORKDIR /src
COPY . .
RUN apk add --no-cache git make
ENV GOTOOLCHAIN=go1.27.5
WORKDIR /src/cli

ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    GOOS="${TARGETOS}"; \
    GOARCH="${TARGETARCH}"; \
    if [ "${TARGETARCH}" = "arm" ] && [ "${TARGETVARIANT}" ]; then \
    GOARM="${TARGETVARIANT#v}"; \
    fi; \
    CGO_ENABLED=0 GOOS="${GOOS}" GOARCH="${GOARCH}" GOARM="${GOARM}" \
    go build -o bin/bigfoot ./cmd/bigfoot

FROM alpine
RUN apk add --no-cache bash ca-certificates curl jq tzdata \
    && addgroup -S bigfoot \
    && adduser -S -G bigfoot -h /home/bigfoot bigfoot \
    && mkdir -p /home/bigfoot \
    && chown bigfoot:bigfoot /home/bigfoot

COPY --from=builder /src/cli/bin/bigfoot /usr/local/bin/bigfoot

USER bigfoot
ENV BIGFOOTPATH=/home/bigfoot
WORKDIR /home/bigfoot
STOPSIGNAL SIGTERM
CMD ["/bin/bash"]
