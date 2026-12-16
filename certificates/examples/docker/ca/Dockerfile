FROM alpine

ADD bigfoot-ca /usr/local/bin/bigfoot-ca
COPY pki /run

# Bigfoot CA
CMD ["bigfoot-ca", "/run/config/ca.json"]
