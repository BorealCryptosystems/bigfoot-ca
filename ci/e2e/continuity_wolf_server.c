//go:build ignore

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

/* Native wolfSSL server for the isolated peer qualification. No verification
 * callback, fallback protocol, session ticket or library patch is installed. */
int main(int argc, char **argv)
{
    int listener = -1, status = 2;
    WOLFSSL_CTX *context = NULL;
    if (argc != 5)
        return 2;
    char *end = NULL;
    errno = 0;
    long port = strtol(argv[1], &end, 10);
    if (errno || !end || *end || port < 1 || port > 65535)
        return 2;
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR || wolfSSL_Init() != WOLFSSL_SUCCESS)
        return 2;
    context = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!context)
        goto done;
    wolfSSL_CTX_set_verify(context, WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    if (wolfSSL_CTX_load_verify_locations(context, argv[2], NULL) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_use_certificate_chain_file(context, argv[3]) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_use_PrivateKey_file(context, argv[4], WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_check_private_key(context) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_set_cipher_list(context, "TLS13-AES256-GCM-SHA384") != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_no_ticket_TLSv13(context) != 0)
        goto done;
    listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons((unsigned short)port)
    };
    struct timeval timeout = {.tv_sec = 300};
    if (listener < 0 || setsockopt(listener, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        bind(listener, (struct sockaddr *)&address, sizeof(address)) || listen(listener, 4))
        goto done;
    /* Readiness probes may close before a ClientHello. Limit all accepted
     * sockets; the harness always terminates and waits for this process. */
    for (int attempts = 0; attempts < 4; attempts++) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0)
            goto done;
        WOLFSSL *connection = wolfSSL_new(context);
        int group = WOLFSSL_SECP384R1MLKEM1024;
        if (!connection || setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
            wolfSSL_set_fd(connection, fd) != WOLFSSL_SUCCESS ||
            wolfSSL_set_groups(connection, &group, 1) != WOLFSSL_SUCCESS ||
            wolfSSL_check_domain_name(connection, "localhost") != WOLFSSL_SUCCESS) {
            wolfSSL_free(connection);
            close(fd);
            goto done;
        }
        int rc = wolfSSL_accept(connection);
        if (rc == WOLFSSL_SUCCESS) {
            char request[2048];
            rc = wolfSSL_read(connection, request, sizeof(request));
            if (rc > 0) {
                const char response[] = "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK";
                rc = wolfSSL_write(connection, response, sizeof(response) - 1);
                if (rc == (int)sizeof(response) - 1) {
                    fprintf(stderr, "verified_client=%ld resumed=%d\n",
                            wolfSSL_get_verify_result(connection), wolfSSL_session_reused(connection));
                }
            }
        } else {
            fprintf(stderr, "accept_error=%d\n", wolfSSL_get_error(connection, rc));
        }
        wolfSSL_free(connection);
        close(fd);
    }
    status = 0;
done:
    if (listener >= 0)
        close(listener);
    wolfSSL_CTX_free(context);
    wolfSSL_Cleanup();
    return status;
}
