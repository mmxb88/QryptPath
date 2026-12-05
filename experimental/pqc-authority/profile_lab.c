#define _POSIX_C_SOURCE 200809L
#include "strict_profile.h"
#include <openssl/pem.h>
#include <openssl/err.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

static void check(int ok, const char *where) {
    if (!ok) { fprintf(stderr,"SETUP_ERROR %s\n",where); ERR_print_errors_fp(stderr); exit(3); }
}
static void pin(const char *file, unsigned char result[32]) {
    FILE *fp=fopen(file,"r"); check(fp!=NULL,"pin file");
    X509 *cert=PEM_read_X509(fp,NULL,NULL,NULL); fclose(fp);
    unsigned int len=0;
    check(cert && X509_digest(cert,EVP_sha256(),result,&len) && len==32,"pin digest");
    X509_free(cert);
}
static int peer(int fd, int server, int scenario) {
    SSL_CTX *ctx=SSL_CTX_new(server?TLS_server_method():TLS_client_method());
    check(qp_configure(ctx,server),"profile");
    check(SSL_CTX_load_verify_locations(ctx,"ca.pem",NULL)==1,"root");
    const char *cert=server?"server.pem":"client.pem";
    const char *key=server?"server.key":"client.key";
    if (server || scenario!=2) {
        check(SSL_CTX_use_certificate_chain_file(ctx,cert)==1,"cert");
        check(SSL_CTX_use_PrivateKey_file(ctx,key,SSL_FILETYPE_PEM)==1,"key");
        check(SSL_CTX_check_private_key(ctx)==1,"key match");
    }
    if (!server && scenario==3) check(SSL_CTX_set1_groups_list(ctx,"X25519")==1,"negative control");
    struct timeval tv={.tv_sec=3,.tv_usec=0};
    check(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv))==0,"read timeout");
    check(setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv))==0,"write timeout");
    SSL *ssl=SSL_new(ctx); check(ssl && SSL_set_fd(ssl,fd)==1,"ssl");
    if (!server && scenario!=5) check(SSL_set1_host(ssl,scenario==6?"wrong.local":"qryptpath.local")==1,"hostname");
    struct qp_evidence e; qp_attach(ssl,&e);
    unsigned char expected[32]; pin(server?"client.pem":"server.pem",expected);
    if ((server && scenario==1) || (!server && scenario==4)) expected[0]^=1;
    int handshake=server?SSL_accept(ssl):SSL_connect(ssl);
    int admitted=handshake==1 && qp_admit(ssl,&e,expected);
    printf("PROFILE_CASE %d %s handshake=%d admitted=%d sent=%u received=%u invalid=%u\n",
           scenario,server?"server":"client",handshake,admitted,e.sent,e.received,e.invalid); fflush(stdout);
    int result=admitted?0:1;
    if (scenario==0 && admitted) {
        char value=0;
        if (server) check(SSL_read(ssl,&value,1)==1 && value=='Q' && SSL_write(ssl,"A",1)==1,"server application");
        else check(SSL_write(ssl,"Q",1)==1 && SSL_read(ssl,&value,1)==1 && value=='A',"client application");
    }
    SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
    return result;
}
int main(int argc,char **argv) {
    check(argc==2,"scenario"); int scenario=atoi(argv[1]); check(scenario>=0&&scenario<=6,"scenario range");
    signal(SIGPIPE,SIG_IGN); alarm(12);
    int fds[2]; check(socketpair(AF_UNIX,SOCK_STREAM,0,fds)==0,"socketpair");
    pid_t child=fork(); check(child>=0,"fork");
    if (!child) {close(fds[0]); _exit(peer(fds[1],0,scenario));}
    close(fds[1]); int server=peer(fds[0],1,scenario),status;
    check(waitpid(child,&status,0)==child && WIFEXITED(status),"child exit");
    int client=WEXITSTATUS(status);
    check(client<=1,"client setup");
    check(server==((scenario==0 || scenario==4 || scenario==5)?0:1),"server admission");
    check(client==((scenario==0 || scenario==1)?0:1),"client admission");
    return 0;
}
