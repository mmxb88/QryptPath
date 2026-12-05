/* Experimental transport. Borrowed nonblocking socket, no fallback or retry. */
#define _POSIX_C_SOURCE 200809L
#include "strict_profile.h"
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <poll.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>

struct qp_conn {
    SSL_CTX *ctx;
    SSL *ssl;
    struct qp_evidence evidence;
    int fd, admitted;
    int64_t deadline;
};
static int64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static int alive(struct qp_conn *c) {
    int64_t now=now_ms();
    return now>=0 && now<c->deadline;
}
static int wait_io(struct qp_conn *c,int error) {
    short events=error==SSL_ERROR_WANT_READ ? POLLIN :
                 error==SSL_ERROR_WANT_WRITE ? POLLOUT : 0;
    if (!events) return 0;
    for (;;) {
        int64_t now=now_ms();
        if (now<0 || now>=c->deadline) return 0;
        struct pollfd p={.fd=c->fd,.events=events};
        int r=poll(&p,1,(int)(c->deadline-now));
        if (r<0 && errno==EINTR) continue;
        return r>0 && (p.revents & events)!=0;
    }
}
void qp_close(struct qp_conn *c) {
    if (!c) return;
    c->admitted=0;
    SSL_free(c->ssl);
    SSL_CTX_free(c->ctx);
    free(c);
}
/* Mandatory, locally supplied full CRL profile. No network discovery.
 * OpenSSL validates issuer, signature and revocation during PKIX.
 * Explicit freshness and ML-DSA-65 signature type are also required.
 * The trusted operator must protect the CRL against rollback. */
static int qp_crl(SSL_CTX *ctx, const char *path) {
    BIO *bio=BIO_new_file(path,"r");
    if (!bio) return 0;
    X509_CRL *crl=PEM_read_bio_X509_CRL(bio,NULL,NULL,NULL);
    BIO_free(bio);
    if (!crl) return 0;
    const ASN1_TIME *last=X509_CRL_get0_lastUpdate(crl);
    const ASN1_TIME *next=X509_CRL_get0_nextUpdate(crl);
    const X509_ALGOR *alg=NULL;
    const ASN1_OBJECT *oid=NULL;
    char id[80];
    X509_CRL_get0_signature(crl,NULL,&alg);
    if (alg) X509_ALGOR_get0(&oid,NULL,NULL,alg);
    int ok=last && next && X509_cmp_current_time(last)<0 &&
        X509_cmp_current_time(next)>0 &&
        oid && OBJ_obj2txt(id,sizeof(id),oid,1)>0 &&
        strcmp(id,"2.16.840.1.101.3.4.3.18")==0 &&
        X509_STORE_add_crl(SSL_CTX_get_cert_store(ctx),crl)==1 &&
        X509_STORE_set_flags(SSL_CTX_get_cert_store(ctx),
            X509_V_FLAG_CRL_CHECK|X509_V_FLAG_CRL_CHECK_ALL)==1;
    X509_CRL_free(crl);
    return ok;
}
struct qp_conn *qp_open_crl(int fd,int server,const char *ca,const char *cert,
                       const char *key,const char *crl,const char *host,const unsigned char *pin,
                       int timeout_ms) {
    int flags=fcntl(fd,F_GETFL);
    int64_t now=now_ms();
    if (flags<0 || !(flags&O_NONBLOCK) || now<0 || timeout_ms<1 ||
        timeout_ms>3000 || !ca || !cert || !key || !crl || !pin ||
        (server!=0 && server!=1) || (!server && (!host || !*host))) return NULL;
    struct qp_conn *c=calloc(1,sizeof(*c));
    if (!c) return NULL;
    c->fd=fd; c->deadline=now+timeout_ms;
    c->ctx=SSL_CTX_new(server?TLS_server_method():TLS_client_method());
    if (!qp_configure(c->ctx,server) ||
        SSL_CTX_load_verify_locations(c->ctx,ca,NULL)!=1 ||
        !qp_crl(c->ctx,crl) ||
        SSL_CTX_use_certificate_chain_file(c->ctx,cert)!=1 ||
        SSL_CTX_use_PrivateKey_file(c->ctx,key,SSL_FILETYPE_PEM)!=1 ||
        SSL_CTX_check_private_key(c->ctx)!=1) goto fail;
    c->ssl=SSL_new(c->ctx);
    if (!c->ssl || SSL_set_fd(c->ssl,fd)!=1) goto fail;
    if (!server) {
        SSL_set_hostflags(c->ssl,X509_CHECK_FLAG_NO_WILDCARDS|X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
        if (SSL_set1_host(c->ssl,host)!=1 || SSL_set_tlsext_host_name(c->ssl,host)!=1) goto fail;
    }
    qp_attach(c->ssl,&c->evidence);
    while (alive(c)) {
        int r=server?SSL_accept(c->ssl):SSL_connect(c->ssl);
        if (r==1) {
            if (!alive(c) || !qp_admit(c->ssl,&c->evidence,pin)) goto fail;
            c->admitted=1;
            return c;
        }
        if (!wait_io(c,SSL_get_error(c->ssl,r))) break;
    }
fail:
    qp_close(c);
    return NULL;
}
/* Return positive byte count only for admitted connections. Any error
 * invalidates this connection; no caller may replay a request. */
int qp_io(struct qp_conn *c,int writing,void *buffer,int length) {
    if (!c || !c->admitted || !buffer || length<1 || length>4100 ||
        (writing!=0 && writing!=1)) return -1;
    while (alive(c)) {
        size_t n=0;
        int r=writing?SSL_write_ex(c->ssl,buffer,(size_t)length,&n):
                      SSL_read_ex(c->ssl,buffer,(size_t)length,&n);
        if (r==1 && n>0 && n<=(size_t)length) return (int)n;
        if (!wait_io(c,SSL_get_error(c->ssl,r))) break;
    }
    c->admitted=0;
    return -1;
}
