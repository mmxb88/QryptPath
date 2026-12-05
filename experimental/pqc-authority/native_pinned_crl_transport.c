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
/* Direct-root, complete CRL only. The same immutable byte snapshot is
 * checked against the persisted digest and loaded into the TLS store. */
#define QP_CRL_LIMIT 65536
static X509_CRL *qp_parse_crl(const unsigned char *raw,int len) {
    if (!raw || len<1 || len>QP_CRL_LIMIT) return NULL;
    BIO *bio=BIO_new_mem_buf(raw,len);
    if (!bio) return NULL;
    X509_CRL *crl=PEM_read_bio_X509_CRL(bio,NULL,NULL,NULL);
    BIO_free(bio);
    return crl;
}
static int qp_crl_profile(X509_CRL *crl,int fresh,uint64_t *number) {
    const ASN1_TIME *last=X509_CRL_get0_lastUpdate(crl);
    const ASN1_TIME *next=X509_CRL_get0_nextUpdate(crl);
    const X509_ALGOR *alg=NULL;
    const ASN1_OBJECT *oid=NULL;
    char id[80];
    int critical=-1;
    ASN1_INTEGER *num=X509_CRL_get_ext_d2i(crl,NID_crl_number,&critical,NULL);
    int ok=num && critical==0 && ASN1_INTEGER_get_uint64(number,num)==1 &&
        *number>0 && *number<=INT64_MAX;
    ASN1_INTEGER_free(num);
    X509_CRL_get0_signature(crl,NULL,&alg);
    if (alg) X509_ALGOR_get0(&oid,NULL,NULL,alg);
    return ok && last && next && ASN1_TIME_check(last) && ASN1_TIME_check(next) &&
        ASN1_TIME_compare(last,next)==-1 &&
        (!fresh || (X509_cmp_current_time(last)<0 && X509_cmp_current_time(next)>0)) &&
        oid && OBJ_obj2txt(id,sizeof(id),oid,1)>0 &&
        strcmp(id,"2.16.840.1.101.3.4.3.18")==0 &&
        X509_CRL_get_ext_by_NID(crl,NID_delta_crl,-1)<0 &&
        X509_CRL_get_ext_by_NID(crl,NID_issuing_distribution_point,-1)<0;
}
/* Offline registry admission: verify the CRL with the exact configured
 * direct root. Rotation may inspect an expired previous version, but
 * the new version and all TLS admissions must be currently valid. */
int qp_crl_number(const char *ca,const unsigned char *raw,int len,int fresh,uint64_t *number) {
    if (!ca || !number || (fresh!=0 && fresh!=1)) return 0;
    X509_CRL *crl=qp_parse_crl(raw,len);
    BIO *bio=BIO_new_file(ca,"r");
    X509 *root=bio?PEM_read_bio_X509(bio,NULL,NULL,NULL):NULL;
    BIO_free(bio);
    EVP_PKEY *key=root?X509_get0_pubkey(root):NULL;
    int ok=crl && root && key && qp_crl_profile(crl,fresh,number) &&
        X509_check_ca(root)>0 && (X509_get_key_usage(root)&KU_CRL_SIGN)!=0 &&
        EVP_PKEY_is_a(key,"ML-DSA-65") &&
        X509_NAME_cmp(X509_CRL_get_issuer(crl),X509_get_subject_name(root))==0 &&
        X509_CRL_verify(crl,key)==1;
    X509_free(root);
    X509_CRL_free(crl);
    return ok;
}
static int qp_crl(SSL_CTX *ctx,const unsigned char *raw,int len,const unsigned char *expected) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int n=0;
    uint64_t number=0;
    if (!raw || len<1 || len>QP_CRL_LIMIT || !expected ||
        EVP_Digest(raw,(size_t)len,digest,&n,EVP_sha256(),NULL)!=1 || n!=32 ||
        CRYPTO_memcmp(digest,expected,32)!=0) return 0;
    X509_CRL *crl=qp_parse_crl(raw,len);
    if (!crl) return 0;
    int ok=qp_crl_profile(crl,1,&number) &&
        X509_STORE_add_crl(SSL_CTX_get_cert_store(ctx),crl)==1 &&
        X509_STORE_set_flags(SSL_CTX_get_cert_store(ctx),
            X509_V_FLAG_CRL_CHECK|X509_V_FLAG_CRL_CHECK_ALL)==1;
    X509_CRL_free(crl);
    return ok;
}
struct qp_conn *qp_open_pinned_crl(int fd,int server,const char *ca,const char *cert,
                       const char *key,const unsigned char *crl,int crl_len,const unsigned char *crl_digest,
                       const char *host,const unsigned char *pin,
                       int timeout_ms) {
    int flags=fcntl(fd,F_GETFL);
    int64_t now=now_ms();
    if (flags<0 || !(flags&O_NONBLOCK) || now<0 || timeout_ms<1 ||
        timeout_ms>3000 || !ca || !cert || !key || !crl || !crl_digest || !pin ||
        (server!=0 && server!=1) || (!server && (!host || !*host))) return NULL;
    struct qp_conn *c=calloc(1,sizeof(*c));
    if (!c) return NULL;
    c->fd=fd; c->deadline=now+timeout_ms;
    c->ctx=SSL_CTX_new(server?TLS_server_method():TLS_client_method());
    if (!qp_configure(c->ctx,server) ||
        SSL_CTX_load_verify_locations(c->ctx,ca,NULL)!=1 ||
        !qp_crl(c->ctx,crl,crl_len,crl_digest) ||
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
