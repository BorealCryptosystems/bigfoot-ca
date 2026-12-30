#!/bin/bash

set -euxo pipefail

function main() {
	cd /nssdb
	# Create a new database. This will generate key4.db, cert9.db and pkcs11.txt files.
	certutil -N -d . --empty-password

	# Import our leaf certificate and private key into the NSS database. This will
	# add one record to the nssPrivate table in the key4.db for the private key and
	# two records to the nssPublic table in the cert9.db - one for the certificate
	# and one for its public key. This will also add a record to the metaData table
	# in the key4.db that holds a signature of the private key's value.
	pk12util -i /leaf.p12 -d . -W ''

	# Resolve object IDs through the application's typed nosql adapter.
	/bin/nss-fixture-ids . > ids.txt.tmp
	mv ids.txt.tmp ids.txt
}

main "$@"
