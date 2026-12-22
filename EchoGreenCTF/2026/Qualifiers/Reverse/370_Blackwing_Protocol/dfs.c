#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
typedef uint32_t u32;
static inline u32 rol(u32 x, int n){ n&=31; return n? (x<<n)|(x>>(32-n)) : x; }
typedef struct { u32 T[8], h, d; } St;
static u32 S[36], K[36], P[36];
static char *tok[200000]; static int tlen[200000]; static int ntok;
static char buf[64];
static unsigned long long leaves=0;
static int MAXDEPTH = 6;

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
static void dfs(St *st, int pos, int depth){
    for(int w=0;w<ntok;w++){
        int L=tlen[w];
        if(pos+L>35) continue;
        int np=pos+L;
        if(np!=35 && (np>33 || depth+1>=MAXDEPTH)) continue;
        St s2=*st;
        const char *t=tok[w];
        for(int j=0;j<L;j++){ step(&s2,pos+j,(unsigned char)t[j]); buf[pos+j]=t[j]; }
        if(np==35){
            step(&s2,35,'}'); leaves++;
            if(fin(&s2)==0xbdcd40b2u){ buf[35]='}'; buf[36]=0; printf("HIT %s\n",buf); fflush(stdout);}
        } else {
            step(&s2,np,'_'); buf[np]='_';
            dfs(&s2,np+1,depth+1);
        }
    }
}
int main(int argc,char**argv){
    if(argc>2) MAXDEPTH=atoi(argv[2]);
    u32 s=0x91e10da5u,k=0,p=0x71;
    for(int i=0;i<36;i++){ s^=s<<13; s^=s>>17; s^=s<<5; S[i]=s; K[i]=k; P[i]=p; k+=0x45d9f3bu; p+=0x3d; }
    FILE*f=fopen(argv[1],"r"); char line[128];
    while(fgets(line,sizeof line,f)){ line[strcspn(line,"\r\n")]=0; if(!*line) continue; tok[ntok]=strdup(line); tlen[ntok]=strlen(line); ntok++; }
    fprintf(stderr,"%d tokens\n",ntok);
    St st; memset(&st,0,sizeof st); st.h=0x9e3779b9u; st.d=0x243f6a88u;
    const char*pre="TAS{"; for(int i=0;i<4;i++){ step(&st,i,(unsigned char)pre[i]); buf[i]=pre[i]; }
    if(argc>3){ /* test mode: full string */
        St t=st; const char*x=argv[3]; for(int i=4;i<36;i++) step(&t,i,(unsigned char)x[i]);
        printf("%08x\n",fin(&t)); return 0; }
    dfs(&st,4,0);
    fprintf(stderr,"leaves %llu\n",leaves);
}
