/* Experimental simulator only. Never opens a device TCTI or provisions NV. */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_tctildr.h>

#define INDEX 0x01500018u
#define ATTR 0x02040044u
#define WRITTEN 0x20000000u
#define NONE ESYS_TR_NONE

static int check(ESYS_CONTEXT *e, ESYS_TR h, int written) {
    TPM2B_NV_PUBLIC *pub=NULL;
    TPM2B_NAME *name=NULL;
    unsigned char raw[128], digest[32];
    size_t off=0;
    unsigned int len=0;
    int ok=0;
    if (Esys_NV_ReadPublic(e,h,NONE,NONE,NONE,&pub,&name)!=TSS2_RC_SUCCESS ||
        !pub || !name) goto out;
    const TPMS_NV_PUBLIC *p=&pub->nvPublic;
    if (p->nvIndex!=INDEX || p->nameAlg!=TPM2_ALG_SHA256 ||
        p->attributes!=(ATTR|(written?WRITTEN:0)) ||
        p->authPolicy.size!=0 || p->dataSize!=32 ||
        name->size!=34 || name->name[0]!=0 || name->name[1]!=11) goto out;
    if (Tss2_MU_TPMS_NV_PUBLIC_Marshal(p,raw,sizeof(raw),&off)!=TSS2_RC_SUCCESS ||
        !EVP_Digest(raw,off,digest,&len,EVP_sha256(),NULL) || len!=32) goto out;
    ok=CRYPTO_memcmp(name->name+2,digest,32)==0;
out:
    Esys_Free(pub); Esys_Free(name);
    return ok;
}

int main(int argc,char **argv) {
    TSS2_TCTI_CONTEXT *t=NULL;
    ESYS_CONTEXT *e=NULL;
    ESYS_TR h=NONE;
    TPM2B_AUTH auth={.size=32};
    TPM2B_MAX_NV_BUFFER data={.size=32},*reply=NULL;
    char conf[256];
    struct stat st;
    int status=1,write,genesis;
    if(argc!=3) return 1;
    write=strcmp(argv[1],"read")!=0;
    genesis=strcmp(argv[1],"genesis")==0;
    if(write && !genesis && strcmp(argv[1],"extend")!=0) return 1;
    if(argv[2][0]!='/' || strlen(argv[2])>100 ||
       strspn(argv[2],"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_-.")!=strlen(argv[2]) ||
       lstat(argv[2],&st)!=0 || !S_ISSOCK(st.st_mode)) return 1;
    if(fread(auth.buffer,1,32,stdin)!=32) goto out;
    for(size_t i=0;i<32;i++)
        if(!strchr("0123456789abcdef",auth.buffer[i]) || !auth.buffer[i]) goto out;
    if(write && fread(data.buffer,1,32,stdin)!=32) goto out;
    if(fgetc(stdin)!=EOF || ferror(stdin)) goto out;
    if(snprintf(conf,sizeof(conf),"swtpm:path=%s",argv[2])<0) goto out;
    if(Tss2_TctiLdr_Initialize(conf,&t)!=TSS2_RC_SUCCESS ||
       Esys_Initialize(&e,t,NULL)!=TSS2_RC_SUCCESS ||
       Esys_SetTimeout(e,1000)!=TSS2_RC_SUCCESS ||
       Esys_TR_FromTPMPublic(e,INDEX,NONE,NONE,NONE,&h)!=TSS2_RC_SUCCESS ||
       !check(e,h,!genesis) ||
       Esys_TR_SetAuth(e,h,&auth)!=TSS2_RC_SUCCESS) goto out;
    if(write) {
        if(Esys_NV_Extend(e,h,h,ESYS_TR_PASSWORD,NONE,NONE,&data)!=TSS2_RC_SUCCESS ||
           !check(e,h,1)) goto out;
    } else {
        if(Esys_NV_Read(e,h,h,ESYS_TR_PASSWORD,NONE,NONE,32,0,&reply)!=TSS2_RC_SUCCESS ||
           !reply || reply->size!=32 || fwrite(reply->buffer,1,32,stdout)!=32 ||
           fflush(stdout)!=0) goto out;
    }
    status=0;
out:
    if(e && h!=NONE) Esys_TR_Close(e,&h);
    Esys_Free(reply);
    if(e) Esys_Finalize(&e);
    if(t) Tss2_TctiLdr_Finalize(&t);
    OPENSSL_cleanse(&auth,sizeof(auth));
    OPENSSL_cleanse(&data,sizeof(data));
    return status;
}
