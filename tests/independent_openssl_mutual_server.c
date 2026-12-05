/* Synthetic loopback laboratory only. No deployed service. */
#define _POSIX_C_SOURCE 200809L
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void require(int ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "LAB_SETUP_ERROR %s\n", what);
        ERR_print_errors_fp(stderr);
        exit(3);
    }
}
static void trace_message(int write_p, int version, int type,
                          const void *buf, size_t len, SSL *ssl, void *arg) {
    (void)version; (void)ssl;
    const unsigned char *p = buf;
    FILE *out = arg;
    if (type != SSL3_RT_HANDSHAKE || len < 4 ||
        (p[0] != SSL3_MT_SERVER_HELLO && p[0] != SSL3_MT_CERTIFICATE_VERIFY)) return;
    fprintf(out, "%s TLS 1.3, Handshake [length %04zx], %s\n",
            write_p ? ">>>" : "<<<", len,
            p[0] == SSL3_MT_SERVER_HELLO ? "ServerHello" : "CertificateVerify");
    for (size_t i = 0; i < len; ++i) {
        fprintf(out, "%s%02x", i % 16 == 0 ? "    " : " ", p[i]);
        if (i % 16 == 15 || i + 1 == len) fputc('\n', out);
    }
    fflush(out);
}
static int exact_der(X509 *a, X509 *b) {
    unsigned char *da = NULL, *db = NULL;
    int na = i2d_X509(a, &da), nb = i2d_X509(b, &db);
    require(na > 0 && nb > 0, "certificate DER");
    int equal = na == nb && CRYPTO_memcmp(da, db, (size_t)na) == 0;
    OPENSSL_free(da);
    OPENSSL_free(db);
    return equal;
}
int main(void) {
    signal(SIGPIPE, SIG_IGN);
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    require(ctx != NULL, "context");
    require(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1, "min TLS");
    require(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1, "max TLS");
    require(SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") == 1, "group");
    require(SSL_CTX_set1_sigalgs_list(ctx, "mldsa65") == 1, "signature");
    require(SSL_CTX_set1_client_sigalgs_list(ctx, "mldsa65") == 1, "client signature");
    require(SSL_CTX_set_num_tickets(ctx, 0) == 1, "disable tickets");
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    require(SSL_CTX_load_verify_locations(ctx, "root.pem", NULL) == 1, "root");
    require(SSL_CTX_use_certificate_chain_file(ctx, "server-chain.pem") == 1, "chain");
    require(SSL_CTX_use_PrivateKey_file(ctx, "leaf.key", SSL_FILETYPE_PEM) == 1, "key");
    require(SSL_CTX_check_private_key(ctx) == 1, "key match");
    FILE *pinfile = fopen("client.pem", "r");
    require(pinfile != NULL, "authorized certificate");
    X509 *pin = PEM_read_X509(pinfile, NULL, NULL, NULL);
    fclose(pinfile);
    require(pin != NULL, "authorized certificate parse");
    FILE *trace = fopen("mutual-native-trace.txt", "w");
    require(trace != NULL, "trace");
    SSL_CTX_set_msg_callback(ctx, trace_message);
    SSL_CTX_set_msg_callback_arg(ctx, trace);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    require(listener >= 0, "socket");
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = 0,
                                .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    require(bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind");
    require(listen(listener, 1) == 0, "listen");
    socklen_t alen = sizeof(addr);
    require(getsockname(listener, (struct sockaddr *)&addr, &alen) == 0, "port");
    printf("NATIVE_READY %u %s\n", ntohs(addr.sin_port), OpenSSL_version(OPENSSL_VERSION));
    fflush(stdout);
    int fd = accept(listener, NULL, NULL);
    close(listener);
    require(fd >= 0, "accept");
    struct timeval timeout = { .tv_sec = 5, .tv_usec = 0 };
    require(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0, "read timeout");
    require(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0, "write timeout");
    SSL *ssl = SSL_new(ctx);
    require(ssl != NULL && SSL_set_fd(ssl, fd) == 1, "connection");
    int code = 0;
    if (SSL_accept(ssl) != 1) {
        printf("NATIVE_TLS_REJECT verify=%ld\n", SSL_get_verify_result(ssl));
        ERR_print_errors_fp(stderr);
        code = 1;
    } else {
        X509 *peer = SSL_get1_peer_certificate(ssl);
        require(peer != NULL && SSL_get_verify_result(ssl) == X509_V_OK, "verified client");
        if (!exact_der(peer, pin)) {
            puts("NATIVE_CLIENT_IDENTITY_REJECT");
            code = 2;
        } else {
            puts("NATIVE_CLIENT_IDENTITY_ACCEPT");
            const char request[] = "GET / HTTP/1.0\r\n\r\n";
            char input[sizeof(request)-1];
            size_t used = 0;
            while (used < sizeof(input)) {
                int n = SSL_read(ssl, input + used, (int)(sizeof(input)-used));
                require(n > 0, "application read");
                used += (size_t)n;
            }
            require(memcmp(input, request, sizeof(input)) == 0, "exact request");
            const char response[] = "HTTP/1.0 200 ok\r\nContent-Length: 2\r\n\r\nOK";
            require(SSL_write(ssl, response, sizeof(response)-1) == (int)(sizeof(response)-1), "response");
            puts("NATIVE_MUTUAL_ACCEPT TLSv1.3 HTTP200");
        }
        X509_free(peer);
        SSL_shutdown(ssl);
    }
    SSL_free(ssl);
    close(fd);
    fclose(trace);
    X509_free(pin);
    SSL_CTX_free(ctx);
    return code;
}
