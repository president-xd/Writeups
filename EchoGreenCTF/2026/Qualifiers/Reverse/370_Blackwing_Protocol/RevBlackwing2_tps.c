// Template phrase searcher. usage: tps clsdir templates.txt
// templates: one per line, class letters separated by spaces (class file <dir>/<L>.txt)
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
typedef uint32_t u32;
static inline u32 rol(u32 x, int n){ n&=31; return n? (x<<n)|(x>>(32-n)) : x; }
typedef struct { u32 T[8], h, d, g; } St;
static u32 S[36], K[36], P[36];
#define MAXW 4000
static char *cw[26][MAXW]; static int cl[26][MAXW]; static int cn[26];
static int cminl[26], cmaxl[26];
static int tpl[16]; static int TL;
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
static inline u32 fin(const St *st){
    u32 a=st->d, acc=0;
    for(int j=0;j<8;j++){ u32 x=(st->T[j]+acc)^a; x=rol(x,5+j); acc+=0x9e3779b9u; a=st->h+x; }
    return a;
}
static int minrest[17], maxrest[17]; // min/max chars needed for slots k..TL-1 incl separators before each
static void rec(const St *st, int pos, int k, char *buf){
    int c=tpl[k]; int last=(k==TL-1);
    for(int x=0;x<cn[c];x++){
        int L=cl[c][x]; int np=pos+L;
        if(last){ if(np!=35) continue; }
        else { int r=35-(np+1); if(r<minrest[k+1]-1 || r>maxrest[k+1]-1) continue; }
        St s2=*st; const char*t=cw[c][x];
        for(int j=0;j<L;j++){ step(&s2,pos+j,(unsigned char)t[j]); buf[pos+j]=t[j]; }
        if(last){
            step(&s2,35,'}');
            if(fin(&s2)==0xbdcd40b2u){ char out[40]; memcpy(out,buf,35); out[35]='}'; out[36]=0;
                #pragma omp critical
                { printf("HIT %s G=%08x%s\n",out,s2.g,(s2.g==0xdeadbeefu||s2.g==0)?" !!!":""); fflush(stdout);} }
        } else {
            step(&s2,np,'_'); buf[np]='_';
            rec(&s2,np+1,k+1,buf);
        }
    }
}
int main(int argc,char**argv){
    u32 s=0x91e10da5u,k=0,p=0x71;
    for(int i=0;i<36;i++){ s^=s<<13; s^=s>>17; s^=s<<5; S[i]=s; K[i]=k; P[i]=p; k+=0x45d9f3bu; p+=0x3d; }
    for(int c=0;c<26;c++){ char fn[512]; snprintf(fn,sizeof fn,"%s/%c.txt",argv[1],'A'+c); FILE*f=fopen(fn,"r"); cminl[c]=99; cmaxl[c]=0; if(!f) continue;
        char line[128]; while(fgets(line,sizeof line,f)&&cn[c]<MAXW){ line[strcspn(line,"\r\n ")]=0; if(!*line) continue; int L=strlen(line);
            int dup=0; for(int i=0;i<cn[c];i++) if(!strcmp(cw[c][i],line)){dup=1;break;} if(dup) continue;
            cw[c][cn[c]]=strdup(line); cl[c][cn[c]]=L; cn[c]++; if(L<cminl[c])cminl[c]=L; if(L>cmaxl[c])cmaxl[c]=L; }
        fclose(f); }
    St st0; memset(&st0,0,sizeof st0); st0.h=0x9e3779b9u; st0.d=0x243f6a88u; st0.g=0x6d2b79f5u;
    const char*pre="TAS{"; for(int i=0;i<4;i++) step(&st0,i,(unsigned char)pre[i]);
    FILE*tf=fopen(argv[2],"r"); char line[256];
    while(fgets(line,sizeof line,tf)){
        TL=0; for(char*q=line;*q;q++) if(*q>='A'&&*q<='Z') tpl[TL++]=*q-'A';
        if(TL<2) continue;
        int bad=0; for(int i=0;i<TL;i++) if(!cn[tpl[i]]) bad=1; if(bad) continue;
        minrest[TL]=0; maxrest[TL]=0;
        for(int i=TL-1;i>=0;i--){ minrest[i]=minrest[i+1]+cminl[tpl[i]]+1; maxrest[i]=maxrest[i+1]+cmaxl[tpl[i]]+1; }
        if(minrest[0]-1>31 || maxrest[0]-1<31) continue;
        fprintf(stderr,"tpl %s",line);
        int c0=tpl[0], c1=tpl[1];
        #pragma omp parallel for schedule(dynamic,1) collapse(2)
        for(int a=0;a<cn[c0];a++) for(int b=0;b<cn[c1];b++){
            char buf[64]; memcpy(buf,pre,4); St s2=st0; int pos=4;
            int L=cl[c0][a]; for(int j=0;j<L;j++){ step(&s2,pos+j,(unsigned char)cw[c0][a][j]); buf[pos+j]=cw[c0][a][j]; }
            pos+=L; step(&s2,pos,'_'); buf[pos]='_'; pos++;
            int L2=cl[c1][b];
            if(TL==2){ if(pos+L2!=35) continue; }
            else { int r=35-(pos+L2+1); if(r<minrest[2]-1 || r>maxrest[2]-1) continue; }
            for(int j=0;j<L2;j++){ step(&s2,pos+j,(unsigned char)cw[c1][b][j]); buf[pos+j]=cw[c1][b][j]; }
            pos+=L2;
            if(TL==2){ step(&s2,35,'}'); if(fin(&s2)==0xbdcd40b2u){ buf[35]='}'; buf[36]=0;
                #pragma omp critical
                { printf("HIT %s G=%08x\n",buf,s2.g); fflush(stdout);} } continue; }
            step(&s2,pos,'_'); buf[pos]='_';
            rec(&s2,pos+1,2,buf);
        }
    }
    return 0;
}
