// Phrase searcher: words from vocab joined by '_', inner length exactly 31, test blackwing hash.
// usage: ps vocab.txt minwords maxwords [prefix_inner] [suffix_inner]
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
typedef uint32_t u32;
static inline u32 rol(u32 x, int n){ n&=31; return n? (x<<n)|(x>>(32-n)) : x; }
typedef struct { u32 T[8], h, d, g; } St;
static u32 S[36], K[36], P[36];
#define MAXT 20000
static char *tok[MAXT]; static int tlen[MAXT]; static int ntok;
static int byl[40][MAXT]; static int nbyl[40];
static int MINW=1, MAXW=6, MINL=99, MAXL=0;
static char suf[40]; static int SL=0; // suffix inner incl leading '_' handled by caller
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
    st->g^=rol(st->d,i%31+1);
}
static inline u32 fin(St *st){
    u32 a=st->d, acc=0;
    for(int j=0;j<8;j++){ u32 x=(st->T[j]+acc)^a; x=rol(x,5+j); acc+=0x9e3779b9u; a=st->h+x; }
    return a;
}
static int END; // position where suffix starts (35-SL)
static void leaf(St *st, int pos, char *buf){
    // pos == END: apply suffix + '}'
    St s2=*st;
    for(int j=0;j<SL;j++) step(&s2,pos+j,(unsigned char)suf[j]);
    step(&s2,35,'}');
    if(fin(&s2)==0xbdcd40b2u){
        char out[40]; memcpy(out,buf,END); memcpy(out+END,suf,SL); out[35]='}'; out[36]=0;
        #pragma omp critical
        { printf("HIT %s G=%08x%s\n",out,s2.g,(s2.g==0xdeadbeefu||s2.g==0)?" !!!":""); fflush(stdout); }
    }
}
// place words starting at pos; nw words already placed
static void rec(const St *st, int pos, int nw, char *buf){
    int rem=END-pos; // chars left for words (incl separators)
    // last word option
    if(nw+1>=MINW && rem>=1 && rem<40){
        for(int x=0;x<nbyl[rem];x++){
            int w=byl[rem][x]; St s2=*st; const char*t=tok[w];
            for(int j=0;j<rem;j++){ step(&s2,pos+j,(unsigned char)t[j]); buf[pos+j]=t[j]; }
            leaf(&s2,END,buf);
        }
    }
    if(nw+2>MAXW) return;
    int wl=MAXW-nw; // words left incl this
    for(int L=MINL; L<=MAXL && L<=rem-1-MINL; L++){
        int r2=rem-L-1; // remaining after this word and '_'
        if(r2 > (wl-1)*(MAXL+1)-1) continue;
        for(int x=0;x<nbyl[L];x++){
            int w=byl[L][x]; St s2=*st; const char*t=tok[w];
            for(int j=0;j<L;j++){ step(&s2,pos+j,(unsigned char)t[j]); buf[pos+j]=t[j]; }
            step(&s2,pos+L,'_'); buf[pos+L]='_';
            rec(&s2,pos+L+1,nw+1,buf);
        }
    }
}
int main(int argc,char**argv){
    if(argc<4){ fprintf(stderr,"usage\n"); return 1; }
    MINW=atoi(argv[2]); MAXW=atoi(argv[3]);
    const char *pre = argc>4? argv[4] : "";
    if(argc>5){ snprintf(suf,sizeof suf,"%s",argv[5]); SL=strlen(suf); }
    u32 s=0x91e10da5u,k=0,p=0x71;
    for(int i=0;i<36;i++){ s^=s<<13; s^=s>>17; s^=s<<5; S[i]=s; K[i]=k; P[i]=p; k+=0x45d9f3bu; p+=0x3d; }
    FILE*f=fopen(argv[1],"r"); char line[128];
    while(fgets(line,sizeof line,f) && ntok<MAXT){ line[strcspn(line,"\r\n ")]=0; if(!*line) continue;
        int L=strlen(line); if(L>=36) continue;
        int dup=0; for(int i=0;i<ntok;i++) if(!strcmp(tok[i],line)){dup=1;break;} if(dup) continue;
        tok[ntok]=strdup(line); tlen[ntok]=L; ntok++; if(L<MINL)MINL=L; if(L>MAXL)MAXL=L; }
    for(int w=0;w<ntok;w++) byl[tlen[w]][nbyl[tlen[w]]++]=w;
    fprintf(stderr,"%d tokens len %d..%d\n",ntok,MINL,MAXL);
    St st; memset(&st,0,sizeof st); st.h=0x9e3779b9u; st.d=0x243f6a88u; st.g=0x6d2b79f5u;
    char buf[64]; snprintf(buf,sizeof buf,"TAS{%s",pre); int PL=strlen(buf);
    for(int i=0;i<PL;i++) step(&st,i,(unsigned char)buf[i]);
    END=35-SL;
    int nw0 = 0; // words counted in prefix are not counted
    // parallelize over first word
    if(PL==END){ leaf(&st,END,buf); return 0; }
    // last-word-only case
    int rem=END-PL;
    if(rem<40 && MINW<=1) for(int x=0;x<nbyl[rem];x++){ int w=byl[rem][x]; St s2=st; char b[64]; memcpy(b,buf,PL);
        for(int j=0;j<rem;j++){ step(&s2,PL+j,(unsigned char)tok[w][j]); b[PL+j]=tok[w][j]; } leaf(&s2,END,b); }
    if(MAXW<2) return 0;
    #pragma omp parallel for schedule(dynamic,1) collapse(2)
    for(int w=0;w<ntok;w++) for(int w2=0;w2<ntok;w2++){
        int L=tlen[w], L2=tlen[w2];
        if(PL+L+1+L2>END) continue;
        char b[64]; memcpy(b,buf,PL); St s2=st;
        for(int j=0;j<L;j++){ step(&s2,PL+j,(unsigned char)tok[w][j]); b[PL+j]=tok[w][j]; }
        step(&s2,PL+L,'_'); b[PL+L]='_';
        int pos=PL+L+1;
        for(int j=0;j<L2;j++){ step(&s2,pos+j,(unsigned char)tok[w2][j]); b[pos+j]=tok[w2][j]; }
        pos+=L2;
        if(pos==END){ if(MINW<=2) leaf(&s2,END,b); continue; }
        if(MAXW<3) continue;
        step(&s2,pos,'_'); b[pos]='_';
        rec(&s2,pos+1,2,b);
    }
    (void)nw0;
    return 0;
}
