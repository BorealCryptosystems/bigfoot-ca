//go:build ignore

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

#include <stdio.h>
#include <string.h>
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

/* Narrow verifier for the DN fixture's root -> issuer -> leaf hierarchy.
 * The issuer is admitted only after verification under the sole approved
 * root. This is not a general-purpose path builder or TLS verifier. */
int main(int argc, char **argv)
{
    int status = 2;
    WOLFSSL_CERT_MANAGER *manager = NULL;
    if (argc != 5 || wolfSSL_Init() != WOLFSSL_SUCCESS)
        return 2;
    manager = wolfSSL_CertManagerNew();
    if (!manager || wolfSSL_CertManagerLoadCA(manager, argv[1], NULL) != WOLFSSL_SUCCESS)
        goto done;
    int rc = wolfSSL_CertManagerVerify(manager, argv[2], WOLFSSL_FILETYPE_PEM);
    if (rc != WOLFSSL_SUCCESS) {
        printf("issuer_error=%d\n", rc);
        status = 1;
        goto done;
    }
    if (wolfSSL_CertManagerLoadCA(manager, argv[2], NULL) != WOLFSSL_SUCCESS)
        goto done;
    if (strcmp(argv[4], "none")) {
        if (wolfSSL_CertManagerEnableCRL(manager, 0) != WOLFSSL_SUCCESS)
            goto done;
        rc = wolfSSL_CertManagerLoadCRLFile(manager, argv[4], WOLFSSL_FILETYPE_PEM);
        if (rc != WOLFSSL_SUCCESS) {
            printf("crl_result=%d\n", rc);
            status = 1;
            goto done;
        }
    }
    rc = wolfSSL_CertManagerVerify(manager, argv[3], WOLFSSL_FILETYPE_PEM);
    printf("leaf_result=%d\n", rc);
    status = rc == WOLFSSL_SUCCESS ? 0 : 1;
done:
    wolfSSL_CertManagerFree(manager);
    wolfSSL_Cleanup();
    return status;
}
