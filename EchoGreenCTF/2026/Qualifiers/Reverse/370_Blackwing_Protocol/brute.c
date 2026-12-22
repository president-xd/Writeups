// usage: ./brute <inner_prefix> [charset]  -- enumerates tail so inner is 31 chars
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
typedef uint32_t u32;
static inline u32 rol(u32 x, int n){ n&=31; return n? (x<<n)|(x>>(32-n)) : x; }
typedef struct { u32 T[8], h, d; } St;
static u32 S[36], K[36], P[36];
static const char *CS; static int NC;

static inline void step(St *st, int i, unsigned c){
    u32 s=S[i];
    int sel=((st->d>>11)^K[i]^s)&3;
    int idx=((s>>27)+5*i)&7;
    int sh=(i&3)*8;
    u32 b=((u32)(i*i+0x29)^c^P[i]^(s>>sh))&0xff;
    u32 t=st->T[idx], v;
    if(sel==0) v=(rol(st->h,i%31+1)+t+b)^(s>>9);
    else if(sel==1) v=rol((b<<sh)^t,(s&15)+1);
    else if(sel==2) v=(t*0x45d9f3bu)^(st->h+b);
    else v=((b+i)*0x27d4eb2du)^t;
    st->T[idx]=v;
    u32 e=(b*0x01010101u)^st->d^v;
    st->d=rol(e,i%23+3)+0x7f4a7c15u;
    st->h=(rol(s+st->d,i%29+1)^st->h)+0x6a09e667u;
}
static inline u32 fin(St *st){
    u32 a=st->d, acc=0;
    for(int j=0;j<8;j++){ u32 x=(st->T[j]+acc)^a; x=rol(x,5+j); acc+=0x9e3779b9u; a=st->h+x; }
    return a;
}
static void rec(const St *st, int pos, char *buf){
    if(pos==35){
        St s2=*st; step(&s2,35,'}');
        if(fin(&s2)==0xbdcd40b2u){ buf[35]='}'; buf[36]=0;
            #pragma omp critical
            { printf("HIT %s\n",buf); fflush(stdout); } }
        return;
    }
    for(int c=0;c<NC;c++){ St s2=*st; step(&s2,pos,(unsigned char)CS[c]); buf[pos]=CS[c]; rec(&s2,pos+1,buf); }
}
int main(int argc,char**argv){
    u32 s=0x91e10da5u,k=0,p=0x71;
    for(int i=0;i<36;i++){ s^=s<<13; s^=s>>17; s^=s<<5; S[i]=s; K[i]=k; P[i]=p; k+=0x45d9f3bu; p+=0x3d; }
    CS = argc>2? argv[2] : "abcdefghijklmnopqrstuvwxyz0123456789_"; NC=strlen(CS);
    char pre[64]; snprintf(pre,sizeof pre,"TAS{%s",argv[1]);
    int L=strlen(pre); if(L>35){ fprintf(stderr,"too long\n"); return 1; }
    St st; memset(&st,0,sizeof st); st.h=0x9e3779b9u; st.d=0x243f6a88u;
    for(int i=0;i<L;i++) step(&st,i,(unsigned char)pre[i]);
    if(L==35){ char b[40]; memcpy(b,pre,35); rec(&st,35,b); return 0; }
    if(L>=34){ char b[40]; memcpy(b,pre,L); rec(&st,L,b); return 0; }
    #pragma omp parallel for collapse(2) schedule(dynamic)
    for(int a=0;a<NC;a++) for(int c=0;c<NC;c++){
        char b[40]; memcpy(b,pre,L); St s2=st;
        step(&s2,L,(unsigned char)CS[a]); b[L]=CS[a];
        step(&s2,L+1,(unsigned char)CS[c]); b[L+1]=CS[c];
        rec(&s2,L+2,b);
    }
    return 0;
}
