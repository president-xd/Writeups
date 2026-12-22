// For each 6-word plain phrase (stdin), replace one word slot with every vocab word fitting 26 letters, leet-expand, hash-check.
// usage: slot vocab.txt < phrases.txt
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
typedef uint32_t u32;
static inline u32 rol(u32 x, int n){ n&=31; return n? (x<<n)|(x>>(32-n)) : x; }
static u32 S[36],K[36],P[36];
static int check(const char *in){ // in: 36 chars
    u32 T[8]={0},h=0x9e3779b9u,d=0x243f6a88u;
    for(int i=0;i<36;i++){ u32 s=S[i]; int sel=((d>>11)^K[i]^s)&3; int idx=((s>>27)+5*i)&7; int sh=(i&3)*8;
      u32 b=((u32)(i*i+0x29)^(unsigned char)in[i]^P[i]^(s>>sh))&0xff; u32 t=T[idx],v;
      if(sel==0) v=(rol(h,i%31+1)+t+b)^(s>>9); else if(sel==1) v=rol((b<<sh)^t,(s&15)+1);
      else if(sel==2) v=(t*0x45d9f3bu)^(h+b); else v=((b+i)*0x27d4eb2du)^t;
      T[idx]=v; u32 e=(b*0x01010101u)^d^v; d=rol(e,i%23+3)+0x7f4a7c15u; h=(rol(s+d,i%29+1)^h)+0x6a09e667u; }
    u32 a=d,acc=0; for(int j=0;j<8;j++){ u32 x=(T[j]+acc)^a; x=rol(x,5+j); acc+=0x9e3779b9u; a=h+x; }
    return a==0xbdcd40b2u;
}
// leet forms of plain word -> up to 3 strings
static int leet(const char *w, char out[3][32]){
    char b[32]; int L=strlen(w); if(L>30) L=30;
    for(int i=0;i<L;i++){ char c=w[i]; b[i]= c=='a'?'4': c=='e'?'3': c=='i'?'1': c=='o'?'0': c; } b[L]=0;
    int n=0; strcpy(out[n++],b);
    int ht=0; for(int i=0;i<L;i++) if(b[i]=='t') ht++;
    if(ht){ strcpy(out[n],b); for(int i=0;i<L;i++) if(out[n][i]=='t') out[n][i]='7'; n++;
        if(b[0]=='t' && ht>1){ strcpy(out[n],b); out[n][0]='7'; n++; } }
    return n;
}
#define MAXV 60000
static char vf[MAXV][3][32]; static int vn[MAXV], vl[MAXV]; static int nv;
static int byl[32][MAXV]; static int nbyl[32];
int main(int argc,char**argv){
    u32 s=0x91e10da5u,k=0,p=0x71;
    for(int i=0;i<36;i++){ s^=s<<13; s^=s>>17; s^=s<<5; S[i]=s; K[i]=k; P[i]=p; k+=0x45d9f3bu; p+=0x3d; }
    FILE*f=fopen(argv[1],"r"); char line[256];
    while(fgets(line,sizeof line,f)&&nv<MAXV){ line[strcspn(line,"\r\n ")]=0; int L=strlen(line); if(!L||L>=24) continue;
        int ok=1; for(int i=0;i<L;i++) if(line[i]<'a'||line[i]>'z') ok=0; if(!ok) continue;
        vn[nv]=leet(line,vf[nv]); vl[nv]=L; byl[L][nbyl[L]++]=nv; nv++; }
    fprintf(stderr,"vocab %d\n",nv);
    // read phrases
    static char ph[200000][6][32]; int np=0;
    while(fgets(line,sizeof line,stdin)&&np<200000){
        line[strcspn(line,"\r\n")]=0; int nw=0; char *tk=strtok(line,"_");
        while(tk&&nw<7){ if(strlen(tk)<31) strcpy(ph[np][nw],tk); nw++; tk=strtok(NULL,"_"); }
        if(nw==6) np++;
    }
    fprintf(stderr,"phrases %d\n",np);
    long long tested=0;
    #pragma omp parallel for schedule(dynamic,4) reduction(+:tested)
    for(int q=0;q<np;q++){
        char lf[6][3][32]; int ln[6], L[6], tot=0;
        for(int i=0;i<6;i++){ ln[i]=leet(ph[q][i],lf[i]); L[i]=strlen(ph[q][i]); tot+=L[i]; }
        for(int slot=0;slot<6;slot++){
            int need=26-(tot-L[slot]); if(need<1||need>=24) continue;
            for(int x=0;x<nbyl[need];x++){ int v=byl[need][x];
                // iterate leet combos: other words' forms (product) x new word forms
                int idx[6]={0};
                for(;;){
                    for(int vv=0;vv<vn[v];vv++){
                        char in[40]; int pos=0; memcpy(in,"TAS{",4); pos=4;
                        for(int i=0;i<6;i++){ const char*w= i==slot? vf[v][vv] : lf[i][idx[i]]; int l=strlen(w); memcpy(in+pos,w,l); pos+=l; if(i<5) in[pos++]='_'; }
                        in[pos++]='}'; if(pos!=36) continue; tested++;
                        if(check(in)){ in[36]=0;
                            #pragma omp critical
                            { printf("HIT %s  (slot %d of %s_%s_%s_%s_%s_%s)\n",in,slot,ph[q][0],ph[q][1],ph[q][2],ph[q][3],ph[q][4],ph[q][5]); fflush(stdout);} }
                    }
                    int i=0; for(;i<6;i++){ if(i==slot) continue; if(++idx[i]<ln[i]) break; idx[i]=0; } if(i==6) break;
                }
            }
        }
    }
    fprintf(stderr,"tested %lld\n",tested);
}
