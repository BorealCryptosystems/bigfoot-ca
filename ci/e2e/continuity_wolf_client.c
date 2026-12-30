//go:build ignore

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

/* Optional passive transcript observers for TLS 1.3 only. The header offsets
 * follow src/internal.c, HashInput and HashOutput in wolfSSL 5.9.6. */
#ifdef OBSERVE
extern int __real_HashInput(WOLFSSL *, const unsigned char *, int);
extern int __real_HashOutput(WOLFSSL *, const unsigned char *, int, int);

static void record(const char *path, const unsigned char *data, size_t count)
{
    FILE *out = fopen(path, "ab");
    if (!out || fwrite(data, 1, count, out) != count || fclose(out) != 0)
        exit(91);
}

int __wrap_HashInput(WOLFSSL *ssl, const unsigned char *data, int count)
{
    int rc = __real_HashInput(ssl, data, count);
    if (rc == 0 && count >= 0)
        record("server.bin", data - 4, (size_t)count + 4);
    return rc;
}

int __wrap_HashOutput(WOLFSSL *ssl, const unsigned char *data, int count, int iv)
{
    int rc = __real_HashOutput(ssl, data, count, iv);
    if (rc == 0 && count >= 5 && iv == 0)
        record("client.bin", data + 5, (size_t)count - 5);
    return rc;
}
#endif

#define REQUIRE(call) do { \
    if ((call) != WOLFSSL_SUCCESS) { \
        fprintf(stderr, "setup failed at %s\n", #call); \
        goto cleanup; \
    } \
} while (0)

int main(int argc, char **argv)
{
    int fd = -1, status = 2;
    WOLFSSL_CTX *ctx = NULL;
    WOLFSSL *ssl = NULL;
    WOLFSSL_ALERT_HISTORY alerts = {0};
    struct timeval limit = {.tv_sec = 300};
    char request[200], response[2048];
    if (argc != 6)
        return 2;
    char *end = NULL;
    errno = 0;
    long parsed_port = strtol(argv[1], &end, 10);
    if (errno || !end || *end || parsed_port < 1 || parsed_port > 65535)
        return 2;
    int port = (int)parsed_port;
    int group = WOLFSSL_SECP384R1MLKEM1024;
    const char *suite = "TLS13-AES256-GCM-SHA384";
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(port)
    };
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR)
        return 2;
    REQUIRE(wolfSSL_Init());
    ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (!ctx)
        goto cleanup;
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    REQUIRE(wolfSSL_CTX_load_verify_locations(ctx, argv[2], NULL));
    REQUIRE(wolfSSL_CTX_set_cipher_list(ctx, suite));
    REQUIRE(wolfSSL_CTX_use_certificate_chain_file(ctx, argv[3]));
    REQUIRE(wolfSSL_CTX_use_PrivateKey_file(ctx, argv[4], WOLFSSL_FILETYPE_PEM));
    REQUIRE(wolfSSL_CTX_check_private_key(ctx));
    if (strcmp(argv[5], "none")) {
        REQUIRE(wolfSSL_CTX_EnableCRL(ctx, 0));
        REQUIRE(wolfSSL_CTX_LoadCRLFile(ctx, argv[5], WOLFSSL_FILETYPE_PEM));
    }
    ssl = wolfSSL_new(ctx);
    if (!ssl)
        goto cleanup;
    REQUIRE(wolfSSL_check_domain_name(ssl, "localhost"));
    REQUIRE(wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, "localhost", 9));
    REQUIRE(wolfSSL_UseKeyShare(ssl, (word16)group));
    REQUIRE(wolfSSL_set_groups(ssl, &group, 1));
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit)) ||
        connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0)
        goto cleanup;
    REQUIRE(wolfSSL_set_fd(ssl, fd));
    int rc = wolfSSL_connect(ssl);
    if (rc != WOLFSSL_SUCCESS) {
        printf("connect_error=%d ", wolfSSL_get_error(ssl, rc));
        status = 1;
        goto cleanup;
    }
    printf("version=%s cipher=%s curve=%s verify=%ld resumed=%d ",
           wolfSSL_get_version(ssl), wolfSSL_get_cipher_name(ssl),
           wolfSSL_get_curve_name(ssl), wolfSSL_get_verify_result(ssl),
           wolfSSL_session_reused(ssl));
    int len = snprintf(request, sizeof(request),
        "GET %s HTTP/1.1\r\nHost: localhost:%d\r\nConnection: close\r\n\r\n",
        "/", port);
    if (len < 0 || (size_t)len >= sizeof(request))
        goto cleanup;
    rc = wolfSSL_write(ssl, request, len);
    if (rc != len) {
        printf("write_error=%d ", wolfSSL_get_error(ssl, rc));
        status = 1;
        goto cleanup;
    }
    size_t used = 0;
    while (used < sizeof(response) - 1) {
        rc = wolfSSL_read(ssl, response + used, (int)(sizeof(response) - used - 1));
        if (rc <= 0) {
            printf("read_error=%d ", wolfSSL_get_error(ssl, rc));
            status = 1;
            goto cleanup;
        }
        used += (size_t)rc;
        if (memchr(response, '\n', used))
            break;
    }
    response[used] = 0;
    int http = 0;
    if (sscanf(response, "HTTP/%*d.%*d %3d", &http) == 1) {
        printf("http=%d ", http);
        status = http == 200 ? 0 : 1;
    }
cleanup:
    if (ssl && wolfSSL_get_alert_history(ssl, &alerts) == WOLFSSL_SUCCESS)
        printf("rx=%d tx=%d ", alerts.last_rx.code, alerts.last_tx.code);
    puts("");
    wolfSSL_free(ssl);
    if (fd >= 0)
        close(fd);
    wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    return status;
}
