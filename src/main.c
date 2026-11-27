#define _POSIX_C_SOURCE 200809L
#include "mdpx.h"
#include <sodium.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <getopt.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static volatile sig_atomic_t stopped;
static void stop(int sig) { (void)sig; stopped=1; }
static double now(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)) { perror("clock_gettime"); exit(2); }
    return t.tv_sec+t.tv_nsec/1e9;
}
static uint64_t stamp(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_REALTIME,&t)||t.tv_sec<0) { perror("realtime clock"); exit(2); }
    return (uint64_t)t.tv_sec*1000+(unsigned long)t.tv_nsec/1000000;
}
static unsigned checksum(const unsigned char *p,size_t n) {
    unsigned s=0;
    for(;n>1;n-=2,p+=2)s+=p[0]*256u+p[1];
    if(n)s+=p[0]*256u;
    while(s>>16)s=(s&65535)+(s>>16);
    return (~s)&65535;
}
static void usage(FILE *f) {
    fprintf(f,"Usage: authping [-c count] [-i seconds] [-W timeout] [-a ed25519|ecdsa-p256] [-k private-file] [-p public.pem] IP ID\n"
              "       authping keygen SECRET PUBLIC\n"
              "       authping keygen-ecdsa PRIVATE.pem PUBLIC.pem\n"
              "       authping public-ecdsa PUBLIC.pem\n"
              "Ed25519 (MDPX v1) is the default. ECDSA (MDPX v2) requires -k PRIVATE.pem.\n"
              "Use -p PUBLIC.pem to check an ECDSA private key against its public key.\n"
              "Defaults: 1 second interval/timeout, unlimited count, authping.key.\n"
              "ID: 1..63 characters [A-Za-z0-9._-]. Ctrl-C prints statistics.\n");
}
static double number(const char *s) {
    char *end; errno=0; double v=strtod(s,&end);
    if(errno||!*s||*end||!isfinite(v)||v<=0||v>86400) { fprintf(stderr,"Invalid positive number: %s\n",s); exit(2); }
    return v;
}
int main(int argc,char **argv) {
    if(sodium_init()<0)return 2;
    if(argc==2&&!strcmp(argv[1],"--help")) { usage(stdout); return 0; }
    if(argc==4&&!strcmp(argv[1],"keygen")) {
        if(keygen(argv[2],argv[3])) { perror("keygen (files must not exist)"); return 2; }
        return 0;
    }
    if(argc==4&&!strcmp(argv[1],"keygen-ecdsa")) {
        if(!p256_keygen(argv[2],argv[3]))return 0;
        fprintf(stderr,"ECDSA key generation failed; output files must not exist\n");
        return 2;
    }
    if(argc==3&&!strcmp(argv[1],"public-ecdsa")) {
        if(!p256_print_public(argv[2]))return 0;
        fprintf(stderr,"Cannot read P-256 public key\n");
        return 2;
    }
    unsigned long count=0; double interval=1,timeout=1;
    const char *secret=NULL,*public=NULL,*algorithm="ed25519"; int opt;
    static const struct option options[] = {
        {"algorithm", required_argument, NULL, 'a'},
        {"public-key", required_argument, NULL, 'p'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}
    };
    while((opt=getopt_long(argc,argv,"ha:p:c:i:W:k:",options,NULL))!=-1) {
        switch(opt) {
        case 'h': usage(stdout); return 0;
        case 'a': algorithm=optarg; break;
        case 'p': public=optarg; break;
        case 'k': secret=optarg; break;
        case 'i': interval=number(optarg); break;
        case 'W': timeout=number(optarg); break;
        case 'c': { char *e; errno=0; count=strtoul(optarg,&e,10);
            if(errno||!*optarg||*e||optarg[0]=='-'||!count) { usage(stderr); return 2; } break; }
        default: usage(stderr); return 2;
        }
    }
    if(argc-optind!=2||!label_valid((unsigned char *)argv[optind+1],strlen(argv[optind+1]))) { usage(stderr); return 2; }
    struct sockaddr_in peer={.sin_family=AF_INET};
    if(inet_pton(AF_INET,argv[optind],&peer.sin_addr)!=1) { fprintf(stderr,"Expected numeric IPv4 address\n"); return 2; }
    int ecdsa=!strcmp(algorithm,"ecdsa-p256");
    if((ecdsa&&!secret)||(!ecdsa&&(strcmp(algorithm,"ed25519")||public))) {
        usage(stderr);
        return 2;
    }
    if(!secret)secret="authping.key";
    unsigned char pk[32],sk[64]={0},sid[16],id[8];
    struct p256_signer signer={0};
    if(ecdsa) {
        if(p256_load(secret,public,&signer)) {
            fprintf(stderr,"Cannot load P-256 key pair; check PEM files, owner and private-key permissions\n");
            return 2;
        }
        p256_key_id(id,signer.point);
    } else {
        if(secret_load(secret,pk,sk)) {
            fprintf(stderr,"Cannot load seed %s; run: authping keygen authping.key authping.pub\n",secret);
            return 2;
        }
        key_id(id,pk);
    }
    int fd=socket(AF_INET,SOCK_DGRAM,IPPROTO_ICMP);
    if(fd<0) { perror("ICMP ping socket (check net.ipv4.ping_group_range)"); EVP_PKEY_free(signer.context); sodium_memzero(sk,sizeof sk); return 2; }
    int one=1;
    if(setsockopt(fd,IPPROTO_IP,IP_RECVTTL,&one,sizeof one)||connect(fd,(struct sockaddr *)&peer,sizeof peer)) { perror("socket setup"); close(fd); EVP_PKEY_free(signer.context); sodium_memzero(sk,sizeof sk); return 2; }
    struct sigaction sa={0}; sa.sa_handler=stop; sigemptyset(&sa.sa_mask);
    sigaction(SIGINT,&sa,NULL); sigaction(SIGTERM,&sa,NULL);
    randombytes_buf(sid,sizeof sid);
    struct workspace w;
    unsigned char tx[512],rx[65536],body[12];
    memcpy(body,"APNG",4); memcpy(body+4,&peer.sin_addr,4); randombytes_buf(body+8,4);
    unsigned long sent=0,received=0; uint64_t seq=0;
    double sum=0,min=1e100,max=0,start=now(),next=start;
    char id_hex[17];
    sodium_bin2hex(id_hex,sizeof id_hex,id,sizeof id);
    setvbuf(stdout,NULL,_IOLBF,0);
    printf("AUTHPING %s (%s) ID=%s: %zu signed data bytes, MDPX v%d %s key_id=%s\n",argv[optind],argv[optind],argv[optind+1],(ecdsa?117:115)+strlen(argv[optind+1])+sizeof body,ecdsa?2:1,algorithm,id_hex);
    int signing_failed=0;
    while(!stopped&&(!count||sent<count)) {
        double t=now();
        if(t<next) { poll(NULL,0,(int)ceil((next-t)*1000)); continue; }
        size_t n;
        uint64_t ts=stamp();
        int encoded=ecdsa
            ? encode_v2(&w,tx+8,&n,body,sizeof body,argv[optind+1],&signer,sid,ts,seq)
            : encode(&w,tx+8,&n,body,sizeof body,argv[optind+1],pk,sk,sid,ts,seq);
        if(encoded) {
            fprintf(stderr,"MDPX signing failed\n");
            signing_failed=1;
            break;
        }
        memset(tx,0,8); tx[0]=8; tx[6]=(unsigned char)(seq>>8); tx[7]=(unsigned char)seq;
        unsigned ck=checksum(tx,n+8); tx[2]=(unsigned char)(ck>>8); tx[3]=(unsigned char)ck;
        double began=now(); ++sent;
        if(send(fd,tx,n+8,0)!=(ssize_t)(n+8))perror("send");
        else {
            double deadline=began+timeout; int got=0;
            while(!stopped&&now()<deadline) {
                struct pollfd pfd={.fd=fd,.events=POLLIN};
                double remaining=deadline-now();
                if(remaining<=0)break;
                int ready=poll(&pfd,1,(int)ceil(remaining*1000));
                if(ready<0) { if(errno==EINTR)continue; perror("poll"); break; }
                if(!ready)break;
                struct iovec iov={rx,sizeof rx};
                union { struct cmsghdr align; unsigned char bytes[128]; } control;
                struct msghdr msg={0}; msg.msg_iov=&iov; msg.msg_iovlen=1;
                msg.msg_control=control.bytes; msg.msg_controllen=sizeof control.bytes;
                ssize_t z=recvmsg(fd,&msg,0);
                if(z<0) { if(errno!=EINTR)perror("recvmsg"); break; }
                if((msg.msg_flags&MSG_TRUNC)||z!=(ssize_t)(n+8)||rx[0]!=0||rx[1]||rx[6]!=tx[6]||rx[7]!=tx[7])continue;
                struct packet p;
                if(decode(rx+8,(size_t)z-8,&p)||p.sequence!=seq||memcmp(p.session,sid,16)||(ecdsa?p256_verify(&w,&p,signer.point):verify(&w,&p,pk))||memcmp(rx+8,tx+8,n))continue;
                int ttl=-1;
                for(struct cmsghdr *c=CMSG_FIRSTHDR(&msg);c;c=CMSG_NXTHDR(&msg,c))
                    if(c->cmsg_level==IPPROTO_IP&&c->cmsg_type==IP_TTL&&c->cmsg_len>=CMSG_LEN(sizeof ttl))memcpy(&ttl,CMSG_DATA(c),sizeof ttl);
                double rtt=(now()-began)*1000; sum+=rtt; if(rtt<min)min=rtt; if(rtt>max)max=rtt;
                ++received; got=1;
                printf("%zd bytes from %s: icmp_seq=%llu ttl=%d time=%.3f ms ID=%s signature=valid\n",z,argv[optind],(unsigned long long)seq,ttl,rtt,p.label);
                break;
            }
            if(!got&&!stopped)printf("Request timeout for icmp_seq=%llu\n",(unsigned long long)seq);
        }
        if(seq==UINT64_MAX)break;
        ++seq; next=began+interval;
    }
    printf("\n--- %s authping statistics ---\n%lu packets transmitted, %lu received, %.1f%% packet loss, time %.0fms\n",argv[optind],sent,received,sent?100.0*(sent-received)/sent:0,(now()-start)*1000);
    if(received)printf("rtt min/avg/max = %.3f/%.3f/%.3f ms\n",min,sum/received,max);
    EVP_PKEY_free(signer.context); sodium_memzero(sk,sizeof sk); close(fd);
    return signing_failed?2:received?0:1;
}
