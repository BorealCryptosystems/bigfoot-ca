FROM golang:alpine AS builder
WORKDIR /src
COPY . .
RUN apk add --no-cache git make
ENV GOTOOLCHAIN=go1.27.4
RUN cd cli && make V=1 bin/bigfoot

FROM alpine
RUN apk add --no-cache ca-certificates \
    && mkdir -p /var/local/bigfoot
COPY --from=builder /src/cli/bin/bigfoot /usr/local/bin/bigfoot
COPY certificates/examples/docker/renewer/crontab /etc/crontabs/root
COPY certificates/examples/docker/renewer/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
CMD ["/usr/sbin/crond", "-l", "2", "-f"]
