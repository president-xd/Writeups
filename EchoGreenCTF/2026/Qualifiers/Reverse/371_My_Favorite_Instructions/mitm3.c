// MITM at trit 266 (flag byte 52). Backward table from (tail10 x year); forward word-graph DFS for flag[4:52].
// usage: mitm3 graph.txt starts.txt tails10.txt years.txt [maxdepthwords]
//  graph.txt: lines "word nxt1 nxt2 ..." ; starts.txt: start words; tails10: 10-char strings (flag[52:62]); years: 4 chars
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <omp.h>
#ifndef TARGET
#define TARGET 0x438f781f9d0e8c84ULL
#endif
static inline uint32_t xs(uint32_t x){x^=x<<13;x^=x>>17;x^=x<<5;return x;}
static inline uint32_t xsinv(uint32_t x){uint32_t y=x;for(int k=0;k<7;k++)y=x^(y<<5);x=y;x^=x>>17;x=x^(x<<13)^(x<<26);return x;}
static inline uint32_t rol(uint32_t x,int r){return (x<<r)|(x>>(32-r));}
static inline uint32_t ror(uint32_t x,int r){return (x>>r)|(x<<(32-r));}
static void chunk_trits(const unsigned char*p,int ln,int dg,uint8_t*out){
  unsigned __int128 v=0; for(int j=ln-1;j>=0;j--)v=(v<<8)|p[j];
  if(ln==8){uint64_t w=(uint64_t)v; for(int q=0;q<dg;q++){out[q]=w%3;w/=3;} return;}
  const uint64_t P40=12157665459056928801ULL;
  unsigned __int128 hi=v/P40; uint64_t lo=(uint64_t)(v%P40);
  for(int q=0;q<40;q++){out[q]=lo%3;lo/=3;}
  uint64_t hl=(uint64_t)(hi/P40), hm=(uint64_t)(hi%P40);
  for(int q=0;q<40;q++){out[40+q]=hm%3;hm/=3;}
  for(int q=80;q<dg;q++){out[q]=hl%3;hl/=3;}
}
static inline void fstep(uint32_t i,uint32_t t,uint32_t*pa,uint32_t*pb){
  uint32_t a=*pa,b=*pb; a=xs((i*0x45d9f3bu+t+0x9e3779b9u)^a);
  uint32_t f=t==0?(b&3):(t-1); uint32_t g=((a>>11)^f^(i*0x27d4eb2du))&0xffff;
  uint32_t n=((a>>27)+t+(i&7))&31; uint32_t h=n?(g&((1u<<n)-1)):0;
  b=rol(xs((a+i)^b^h^(t*0x01010101u)),7); *pa=a;*pb=b;}
static void unfin(uint64_t x,uint32_t*pa,uint32_t*pb){
  x^=x>>32; uint64_t K=0x9e6c63d0676a9a99ULL,inv=K; for(int k=0;k<6;k++)inv*=2-K*inv;
  x*=inv; x^=(x>>29)^(x>>58); uint32_t b=x>>32; *pb=b; *pa=xsinv((uint32_t)x)^b^0xa5c31e27u;}
typedef struct{uint64_t k;uint32_t id;}ent;
static ent*BT; static size_t NBT,CAPB;
static uint8_t btr[348]; static uint32_t*BIX;
static void bdfs(int i,uint32_t a1,uint32_t b1,uint32_t id){
  if(i<266){ if(NBT==CAPB){CAPB*=2;BT=realloc(BT,CAPB*sizeof(ent));} BT[NBT].k=((uint64_t)a1<<32)|b1; BT[NBT].id=id; NBT++; return; }
  uint32_t t=btr[i];
  uint32_t a0=xsinv(a1)^((uint32_t)i*0x45d9f3bu+t+0x9e3779b9u);
  uint32_t X=xsinv(ror(b1,7)); uint32_t Y=X^(a1+(uint32_t)i)^(t*0x01010101u);
  uint32_t n=((a1>>27)+t+((uint32_t)i&7))&31; uint32_t mask=n?((1u<<n)-1):0;
  if(t){ uint32_t g=((a1>>11)^(t-1)^((uint32_t)i*0x27d4eb2du))&0xffff; bdfs(i-1,a0,Y^(g&mask),id); }
  else { uint32_t g0=((a1>>11)^((uint32_t)i*0x27d4eb2du))&0xffff;
    for(uint32_t lo=0;lo<4;lo++){ uint32_t h=(g0^lo)&mask; uint32_t b0=Y^h; if((b0&3)==lo) bdfs(i-1,a0,b0,id);} }
}
static int cmpe(const void*x,const void*y){uint64_t a=((ent*)x)->k,b=((ent*)y)->k;return a<b?-1:a>b;}
static char*readall(const char*fn,size_t*n){FILE*f=fopen(fn,"rb");if(!f){perror(fn);exit(1);}fseek(f,0,2);*n=ftell(f);fseek(f,0,0);char*b=malloc(*n+1);fread(b,1,*n,f);b[*n]=0;fclose(f);return b;}
static size_t splitlines(char*b,char***out,int need){size_t cap=1024,n=0;char**v=malloc(cap*sizeof(char*));
  for(char*l=b;*l;){char*e=strchr(l,'\n');if(e)*e=0;size_t L=strlen(l);if(L&&l[L-1]=='\r')l[--L]=0;
    if(need<0?L>0:(int)L==need){if(n==cap){cap*=2;v=realloc(v,cap*sizeof(char*));}v[n++]=l;} if(!e)break;l=e+1;}
  *out=v;return n;}
// graph
static int NW; static char**WS; static int*WL; static int**ADJ; static int*NADJ;
static int findw(const char*w){for(int i=0;i<NW;i++)if(!strcmp(WS[i],w))return i;return -1;}
static char**TL,**YL; static size_t NTL,NYL;
static uint32_t A0,B0; static unsigned long long CNT=0,FOUND=0;
typedef struct{char buf[128];uint32_t sa[5],sb[5];int done;} fctx; // done = number of chunks done (chunk k ends at 16,32,40,48)
static const int CE[4]={16,32,40,48};
static void check(fctx*c){
  // chunks all done; c->sa[4],sb[4] = state at trit 266
  uint64_t key=((uint64_t)c->sa[4]<<32)|c->sb[4];
  size_t bk=key>>40; size_t lo=BIX[bk],hi=BIX[bk+1]; while(lo<hi){size_t md=(lo+hi)/2;if(BT[md].k<key)lo=md+1;else hi=md;}
  while(lo<NBT&&BT[lo].k==key){ uint32_t id=BT[lo].id; size_t it=id/NYL,iy=id%NYL;
    #pragma omp critical
    {printf("FOUND TAS{%.48s%.10s_%.4s}\n",c->buf,TL[it],YL[iy]);fflush(stdout);}
    __atomic_add_fetch(&FOUND,1,__ATOMIC_RELAXED); lo++; }
}
static void advance(fctx*c,int len){
  // compute any chunks completed by current buffer length
  while(c->done<4 && len>=CE[c->done]){
    int k=c->done; int st=(k==0)?0:CE[k-1]; int ln=CE[k]-st; int dg=(ln==16)?82:41; int t0=20+(k==0?0:(k==1?82:(k==2?164:205)));
    uint8_t tr[82]; chunk_trits((unsigned char*)c->buf+st,ln,dg,tr);
    uint32_t a=(k==0)?A0:c->sa[k],b=(k==0)?B0:c->sb[k];
    for(int q=0;q<dg;q++)fstep(t0+q,tr[q],&a,&b);
    c->sa[k+1]=a;c->sb[k+1]=b;c->done++;
  }
}
static int MAXW=12;
static void dfs(fctx*c,int len,int last,int depth){
  if(len>=48){ __atomic_add_fetch(&CNT,1,__ATOMIC_RELAXED); check(c); return; }
  if(depth>=MAXW)return;
  int r=48-len-1; const char*prevw=NULL;
  for(int j=0;j<NADJ[last];j++){int w=ADJ[last][j]; int nl=len+1+WL[w];
    if(nl>=48){ if(r<=0){ if(prevw)continue; } else if(prevw && WL[w]>=r && !memcmp(prevw,WS[w],r)) continue; prevw=WS[w]; }
    c->buf[len]='_'; memcpy(c->buf+len+1,WS[w],WL[w]); c->buf[nl]=0;
    int saved=c->done; advance(c,nl);
    dfs(c,nl,w,depth+1);
    c->done=saved; }
}
int main(int argc,char**argv){
  uint32_t FA,FB; unfin(TARGET,&FA,&FB);
  if(argc>5)MAXW=atoi(argv[5]);
  size_t sz; char*gb=readall(argv[1],&sz); char**gl; size_t ng=splitlines(gb,&gl,-1);
  NW=ng; WS=malloc(NW*sizeof(char*)); WL=malloc(NW*4); ADJ=malloc(NW*sizeof(int*)); NADJ=calloc(NW,4);
  char**toks=malloc(ng*sizeof(char*));
  for(int i=0;i<NW;i++){toks[i]=strdup(gl[i]); char*s=strtok(gl[i]," "); WS[i]=s; WL[i]=strlen(s);}
  // simple hash map for lookup
  for(int i=0;i<NW;i++){ int cap=16,n=0; int*v=malloc(cap*4); char*s=strtok(toks[i]," "); s=strtok(NULL," ");
    while(s){int w=findw(s); if(w>=0){if(n==cap){cap*=2;v=realloc(v,cap*4);}v[n++]=w;} s=strtok(NULL," ");}
    ADJ[i]=v;NADJ[i]=n; }
  char*sb=readall(argv[2],&sz); char**sl; size_t ns=splitlines(sb,&sl,-1);
  int*starts=malloc(ns*4); int nst=0; for(size_t i=0;i<ns;i++){int w=findw(sl[i]); if(w>=0)starts[nst++]=w;}
  char*tb=readall(argv[3],&sz); NTL=splitlines(tb,&TL,10);
  char*yb=readall(argv[4],&sz); NYL=splitlines(yb,&YL,4);
  fprintf(stderr,"words %d starts %d tails %zu years %zu\n",NW,nst,NTL,NYL);
  CAPB=1<<20; BT=malloc(CAPB*sizeof(ent));
  for(size_t it=0;it<NTL;it++)for(size_t iy=0;iy<NYL;iy++){unsigned char s[16]; memcpy(s,TL[it],10); s[10]='_'; memcpy(s+11,YL[iy],4); s[15]='}';
    chunk_trits(s,16,82,btr+266); bdfs(347,FA,FB,(uint32_t)(it*NYL+iy));}
  qsort(BT,NBT,sizeof(ent),cmpe); fprintf(stderr,"back table %zu\n",NBT);
  BIX=calloc((1<<24)+1,4); for(size_t q=0;q<NBT;q++)BIX[(BT[q].k>>40)+1]++; for(size_t q=0;q<(1u<<24);q++)BIX[q+1]+=BIX[q];
  uint8_t ptr[20]; const unsigned char pre[4]={'T','A','S','{'}; int k=0;
  for(int j=0;j<4;j++){unsigned c=pre[j];for(int q=0;q<5;q++){ptr[k++]=c%3;c/=3;}}
  A0=0x91e10da5u;B0=0x6d2b79f5u; for(int i=0;i<20;i++)fstep(i,ptr[i],&A0,&B0);
  unsigned long long cnt=0;
  #pragma omp parallel for schedule(dynamic,1) reduction(+:cnt)
  for(int s=0;s<nst;s++){ fctx c; c.done=0; int w=starts[s]; memcpy(c.buf,WS[w],WL[w]); c.buf[WL[w]]=0;
    unsigned long long before=0; (void)before; advance(&c,WL[w]);
    // local counter via thread-private global is racy; count via return of dfs instead
    unsigned long long *pc=&cnt; (void)pc;
    dfs(&c,WL[w],w,1); }
  fprintf(stderr,"done; leaves %llu found %llu\n",CNT,FOUND);
  return 0;}
