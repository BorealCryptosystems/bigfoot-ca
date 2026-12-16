all: binaries build up

binaries:
	CGO_ENABLED=0 GOOS=linux go build -o ca/bigfoot-ca github.com/BorealCryptosystems/bigfoot-ca/certificates/cmd/bigfoot-ca

build: build-nginx build-ca build-renewer
build-nginx:
	docker build -t nginx-test:latest nginx
build-ca:
	docker build -t bigfoot-ca-test:latest ca
build-renewer:
	docker build -f renewer/Dockerfile -t bigfoot-renewer-test:latest ../../..

up:
	docker-compose up

down:
	docker-compose down

inspect:
	bigfoot certificate inspect https://localhost:4443 --insecure

.PHONY: all binaries up down inspect
.PHONY: build build-nginx build-ca build-renewer
