v3.107: ids-tool
	mkdir v3.107
	docker build -t nssdb-v3.107 -f 3_107.Dockerfile .
	docker run --rm -it --volume ./v3.107: ids-tool/nssdb nssdb-v3.107 /bin/fixtures.sh

v3.51: ids-tool
	mkdir v3.51
	docker build -t nssdb-v3.51 -f 3_51.Dockerfile .
	docker run --rm -it --volume ./v3.51: ids-tool/nssdb nssdb-v3.51 /bin/fixtures.sh

.PHONY: ids-tool
ids-tool:
	mkdir -p .tools
	CGO_ENABLED=0 GOOS=linux go build -o .tools/nss-fixture-ids ./ids
