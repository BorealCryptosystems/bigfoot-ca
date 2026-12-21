FROM golang:alpine AS builder

WORKDIR /src
COPY . .
RUN apk add --no-cache git make
ENV GOTOOLCHAIN=go1.27.5
ARG SOURCE_VERSION
ARG SOURCE_BUILD_TIME
RUN case "$SOURCE_VERSION" in ''|*[!a-zA-Z0-9._+-]*) exit 1;; esac \
    && case "$SOURCE_BUILD_TIME" in ''|*[!0-9TZ:-]*) exit 1;; esac
RUN cd certificates && CGO_ENABLED=0 go build \
    -ldflags="-w -X main.Version=${SOURCE_VERSION} -X main.BuildTime=${SOURCE_BUILD_TIME}" \
    -o bin/bigfoot-ca ./cmd/bigfoot-ca
RUN cd cli && CGO_ENABLED=0 go build \
    -ldflags="-w -X main.Version=${SOURCE_VERSION} -X main.BuildTime=${SOURCE_BUILD_TIME}" \
    -o bin/bigfoot ./cmd/bigfoot

FROM smallstep/step-kms-plugin:cloud@sha256:294d511ab79fd391c2aa956e52783d4d1bec27347558a4cc4c0ae815ec1d24a6 AS kms

FROM alpine
RUN apk add --no-cache bash ca-certificates curl jq libcap tzdata \
    && addgroup -S bigfoot \
    && adduser -S -G bigfoot -h /home/bigfoot bigfoot \
    && mkdir -p /home/bigfoot \
    && chown bigfoot:bigfoot /home/bigfoot

COPY --from=builder /src/certificates/bin/bigfoot-ca /usr/local/bin/bigfoot-ca
COPY --from=builder /src/cli/bin/bigfoot /usr/local/bin/bigfoot
COPY --from=kms /usr/local/bin/step-kms-plugin /usr/local/bin/bigfoot-kms-plugin
RUN setcap cap_net_bind_service=+ep /usr/local/bin/bigfoot-ca

USER bigfoot
ENV BIGFOOTPATH=/home/bigfoot
ENV CONFIGPATH=/home/bigfoot/config/ca.json
ENV PWDPATH=/home/bigfoot/secrets/password
VOLUME ["/home/bigfoot"]
STOPSIGNAL SIGTERM
HEALTHCHECK CMD bigfoot ca health 2>/dev/null | grep "^ok" >/dev/null

COPY certificates/docker/entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/bash", "/entrypoint.sh"]
CMD ["/usr/local/bin/bigfoot-ca", "--password-file", "/home/bigfoot/secrets/password", "/home/bigfoot/config/ca.json"]
