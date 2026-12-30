FROM fedora:30

RUN dnf install -y nss-tools

COPY .tools/nss-fixture-ids /bin/nss-fixture-ids
COPY fixtures.sh /bin
COPY leaf.p12 /

RUN mkdir /nssdb
WORKDIR /nssdb
