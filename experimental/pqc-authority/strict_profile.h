#ifndef QP_STRICT_PROFILE_H
#define QP_STRICT_PROFILE_H
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/crypto.h>
#include <string.h>

/* Experimental TLS admission, not an authority or permanence backend. */
struct qp_evidence { unsigned sent, received, invalid; };
static void qp_observe(int write_p, int version, int type, const void *buf,
                       size_t len, SSL *ssl, void *arg) {
    (void)version; (void)ssl;
    struct qp_evidence *e = arg;
    const unsigned char *p = buf;
    if (type != SSL3_RT_HANDSHAKE || len == 0 || p[0] != SSL3_MT_CERTIFICATE_VERIFY) return;
    if (len != 3317 || p[1] != 0 || p[2] != 12 || p[3] != 241 ||
        p[4] != 9 || p[5] != 5 || p[6] != 12 || p[7] != 237) {
        e->invalid = 1;
        return;
    }
    if (write_p) { if (++e->sent != 1) e->invalid = 1; }
    else { if (++e->received != 1) e->invalid = 1; }
}
static int qp_configure(SSL_CTX *ctx, int server) {
    if (!ctx || (server != 0 && server != 1)) return 0;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") != 1 ||
        SSL_CTX_set1_sigalgs_list(ctx, "mldsa65") != 1 ||
        SSL_CTX_set1_client_sigalgs_list(ctx, "mldsa65") != 1 ||
        SSL_CTX_set_num_tickets(ctx, 0) != 1 ||
        SSL_CTX_set_max_early_data(ctx, 0) != 1) return 0;
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | (server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), NULL);
    return 1;
}
static void qp_attach(SSL *ssl, struct qp_evidence *e) {
    memset(e, 0, sizeof(*e));
    SSL_set_msg_callback(ssl, qp_observe);
    SSL_set_msg_callback_arg(ssl, e);
}
static int qp_admit(SSL *ssl, const struct qp_evidence *e,
                    const unsigned char expected_pin[32]) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    if (!ssl || !e || !expected_pin || !SSL_is_init_finished(ssl) ||
        SSL_version(ssl) != TLS1_3_VERSION || SSL_session_reused(ssl) ||
        SSL_get_verify_result(ssl) != X509_V_OK ||
        e->invalid || e->sent != 1 || e->received != 1) return 0;
    if (!SSL_is_server(ssl) && !X509_VERIFY_PARAM_get0_host(SSL_get0_param(ssl), 0)) return 0;
    const char *group = SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl));
    if (!group || strcmp(group, "X25519MLKEM768") != 0) return 0;
    X509 *peer = SSL_get0_peer_certificate(ssl);
    if (!peer || !X509_digest(peer, EVP_sha256(), digest, &n) || n != 32) return 0;
    EVP_PKEY *key = X509_get0_pubkey(peer);
    return key && EVP_PKEY_is_a(key, "ML-DSA-65") && CRYPTO_memcmp(digest, expected_pin, 32) == 0;
}
#endif
