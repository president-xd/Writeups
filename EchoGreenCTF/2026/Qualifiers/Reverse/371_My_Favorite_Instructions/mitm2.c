// MITM at trit 184 (flag byte 36). usage: mitm2 pre.txt tails.txt years.txt
//  pre lines: flag[4:36] (32 chars); tails: flag[36:63] (27 chars, ends with '_'); years: 4 digits per line
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <omp.h>
#define TARGET 0x438f781f9d0e8c84ULL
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
static uint64_t*K; static size_t NP; static char (*P)[33];
typedef struct{uint8_t tr[348];int n;uint64_t st[4096];}bctx;
static void bdfs(bctx*c,int i,uint32_t a1,uint32_t b1,int lo_i){
  if(i<lo_i){ if(c->n<4096) c->st[c->n++]=((uint64_t)a1<<32)|b1; return; }
  uint32_t t=c->tr[i];
  uint32_t a0=xsinv(a1)^((uint32_t)i*0x45d9f3bu+t+0x9e3779b9u);
  uint32_t X=xsinv(ror(b1,7)); uint32_t Y=X^(a1+(uint32_t)i)^(t*0x01010101u);
  uint32_t n=((a1>>27)+t+((uint32_t)i&7))&31; uint32_t mask=n?((1u<<n)-1):0;
  if(t){ uint32_t g=((a1>>11)^(t-1)^((uint32_t)i*0x27d4eb2du))&0xffff; bdfs(c,i-1,a0,Y^(g&mask),lo_i); }
  else { uint32_t g0=((a1>>11)^((uint32_t)i*0x27d4eb2du))&0xffff;
    for(uint32_t lo=0;lo<4;lo++){ uint32_t h=(g0^lo)&mask; uint32_t b0=Y^h; if((b0&3)==lo) bdfs(c,i-1,a0,b0,lo_i);} }
}
static int cmpu(const void*x,const void*y){uint64_t a=*(uint64_t*)x,b=*(uint64_t*)y;return a<b?-1:a>b;}
static char*readall(const char*fn,size_t*n){FILE*f=fopen(fn,"rb");if(!f){perror(fn);exit(1);}fseek(f,0,2);*n=ftell(f);fseek(f,0,0);char*b=malloc(*n+1);fread(b,1,*n,f);b[*n]=0;fclose(f);return b;}
static size_t splitlines(char*b,char***out,int need){size_t cap=1024,n=0;char**v=malloc(cap*sizeof(char*));
  for(char*l=b;*l;){char*e=strchr(l,'\n');if(e)*e=0;size_t L=strlen(l);if(L&&l[L-1]=='\r')l[--L]=0;
    if((int)L==need){if(n==cap){cap*=2;v=realloc(v,cap*sizeof(char*));}v[n++]=l;} if(!e)break;l=e+1;}
  *out=v;return n;}
int main(int argc,char**argv){
  uint32_t FA,FB; unfin(TARGET,&FA,&FB);
  size_t sz; char**pl; char*pb=readall(argv[1],&sz); NP=splitlines(pb,&pl,32);
  K=malloc(NP*8);
  uint8_t ptr[20]; const unsigned char pre[4]={'T','A','S','{'}; int k=0;
  for(int j=0;j<4;j++){unsigned c=pre[j];for(int q=0;q<5;q++){ptr[k++]=c%3;c/=3;}}
  uint32_t a0=0x91e10da5u,b0=0x6d2b79f5u; for(int i=0;i<20;i++)fstep(i,ptr[i],&a0,&b0);
  #pragma omp parallel for schedule(static)
  for(size_t j=0;j<NP;j++){uint8_t tr[164];chunk_trits((unsigned char*)pl[j],16,82,tr);chunk_trits((unsigned char*)pl[j]+16,16,82,tr+82);
    uint32_t a=a0,b=b0;for(int q=0;q<164;q++)fstep(20+q,tr[q],&a,&b);K[j]=((uint64_t)a<<32)|b;}
  uint64_t*Ks=malloc(NP*8);memcpy(Ks,K,NP*8);qsort(Ks,NP,8,cmpu);
  fprintf(stderr,"prefixes %zu\n",NP);
  char**tl; char*tb=readall(argv[2],&sz); size_t NT=splitlines(tb,&tl,27);
  char**yl; char*yb=readall(argv[3],&sz); size_t NY=splitlines(yb,&yl,4);
  fprintf(stderr,"tails %zu years %zu\n",NT,NY);
  unsigned long long tot=0,found=0;
  #pragma omp parallel reduction(+:tot,found)
  { bctx*c=malloc(sizeof(bctx));
    #pragma omp for schedule(dynamic,64)
    for(size_t j=0;j<NT*NY;j++){ size_t it=j/NY,iy=j%NY; unsigned char s[32]; memcpy(s,tl[it],27); memcpy(s+27,yl[iy],4); s[31]='}';
      chunk_trits(s,8,41,c->tr+184); chunk_trits(s+8,8,41,c->tr+225); chunk_trits(s+16,16,82,c->tr+266);
      c->n=0; bdfs(c,347,FA,FB,184); tot+=c->n;
      for(int q=0;q<c->n;q++){ uint64_t key=c->st[q]; size_t lo=0,hi=NP; while(lo<hi){size_t md=(lo+hi)/2;if(Ks[md]<key)lo=md+1;else hi=md;}
        if(lo<NP&&Ks[lo]==key){ for(size_t z=0;z<NP;z++) if(K[z]==key){
          #pragma omp critical
          {printf("FOUND TAS{%.32s%.27s%.4s}\n",pl[z],tl[it],yl[iy]);fflush(stdout);} found++; } } } }
  }
  fprintf(stderr,"backstates %llu found %llu\n",tot,found);
  return 0;}
