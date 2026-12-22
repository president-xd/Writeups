// 5-list search using the GF(2)-linear, chunk-separable 'a' register.
// final a = L^348(a0) ^ XOR_i L^(348-i)(i*K+t_i+C)   (L = xorshift32, linear over GF(2))
// usage: s5 W1 W2 W3 W4 W5   (window files: 16,16,8,8,15 chars = flag[4:20],[20:36],[36:44],[44:52],[52:67])
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#ifndef TARGET
#define TARGET 0x438f781f9d0e8c84ULL
#endif
#include <omp.h>
static inline uint32_t xs(uint32_t x){x^=x<<13;x^=x>>17;x^=x<<5;return x;}
static inline uint32_t xsinv(uint32_t x){uint32_t y=x;for(int k=0;k<7;k++)y=x^(y<<5);x=y;x^=x>>17;x=x^(x<<13)^(x<<26);return x;}
static inline uint32_t rol(uint32_t x,int r){return (x<<r)|(x>>(32-r));}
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
  uint32_t a=*pa,b=*pb;
  a=xs((i*0x45d9f3bu+t+0x9e3779b9u)^a);
  uint32_t f=t==0?(b&3):(t-1);
  uint32_t g=((a>>11)^f^(i*0x27d4eb2du))&0xffff;
  uint32_t n=((a>>27)+t+(i&7))&31;
  uint32_t h=n?(g&((1u<<n)-1)):0;
  b=rol(xs((a+i)^b^h^(t*0x01010101u)),7);
  *pa=a;*pb=b;}
static void unfin(uint64_t x,uint32_t*pa,uint32_t*pb){
  x^=x>>32; uint64_t K=0x9e6c63d0676a9a99ULL,inv=K; for(int k=0;k<6;k++)inv*=2-K*inv;
  x*=inv; x^=(x>>29)^(x>>58); uint32_t b=x>>32; *pb=b; *pa=xsinv((uint32_t)x)^b^0xa5c31e27u;}
static uint32_t Lpow(uint32_t x,int e){while(e--)x=xs(x);return x;}
static uint32_t C[348][3];
static const int OFF[5]={4,20,36,44,52},LN[5]={16,16,8,8,16},DG[5]={82,82,41,41,82},T0[5]={20,102,184,225,266};
typedef struct{char (*s)[17];uint32_t*A;size_t n;} wl;
static wl W[5];
static void loadw(int c,const char*fn){
  FILE*f=fopen(fn,"r"); if(!f){perror(fn);exit(1);} size_t cap=1024,n=0; char (*s)[17]=malloc(cap*17); char line[256];
  int need=(c==4)?15:LN[c];
  while(fgets(line,sizeof line,f)){size_t L=strlen(line);while(L&&(line[L-1]=='\n'||line[L-1]=='\r'))line[--L]=0;
    if((int)L!=need)continue; if(n==cap){cap*=2;s=realloc(s,cap*17);} memcpy(s[n],line,need); if(c==4)s[n][15]='}'; s[n][16]=0; n++;}
  fclose(f); W[c].s=s; W[c].n=n; W[c].A=malloc(n*4);
  for(size_t j=0;j<n;j++){uint8_t tr[82]; chunk_trits((unsigned char*)s[j],LN[c],DG[c],tr); uint32_t A=0;
    for(int q=0;q<DG[c];q++)A^=C[T0[c]+q][tr[q]]; W[c].A[j]=A;}
  fprintf(stderr,"W%d: %zu\n",c+1,n);}
typedef struct{uint32_t k;uint32_t p;}ent;
int main(int argc,char**argv){
  if(argc<6){fprintf(stderr,"usage\n");return 1;}
  uint32_t FA,FB; unfin(TARGET,&FA,&FB);
  for(int i=0;i<348;i++)for(int t=0;t<3;t++)C[i][t]=Lpow((uint32_t)i*0x45d9f3bu+t+0x9e3779b9u,348-i);
  // constant part: a0 and the fixed "TAS{" trits
  uint8_t ptr[20]; const unsigned char pre[4]={'T','A','S','{'}; int k=0;
  for(int j=0;j<4;j++){unsigned c=pre[j];for(int q=0;q<5;q++){ptr[k++]=c%3;c/=3;}}
  uint32_t need=FA^Lpow(0x91e10da5u,348); for(int i=0;i<20;i++)need^=C[i][ptr[i]];
  // forward state after prefix "TAS{"
  uint32_t a0=0x91e10da5u,b0=0x6d2b79f5u; for(int i=0;i<20;i++)fstep(i,ptr[i],&a0,&b0);
  for(int c=0;c<5;c++)loadw(c,argv[1+c]);
  size_t N1=W[0].n,N2=W[1].n; size_t NT=N1*N2; if(NT>=(1ULL<<32)){fprintf(stderr,"table too big\n");return 1;}
  // forward states after W1
  uint32_t*S1a=malloc(N1*4),*S1b=malloc(N1*4);
  #pragma omp parallel for schedule(static)
  for(size_t j=0;j<N1;j++){uint8_t tr[82];chunk_trits((unsigned char*)W[0].s[j],16,82,tr);uint32_t a=a0,b=b0;for(int q=0;q<82;q++)fstep(20+q,tr[q],&a,&b);S1a[j]=a;S1b[j]=b;}
  // table keyed by A1^A2, bucketed by top 24 bits
  const int BB=24; size_t NB=1ULL<<BB; uint32_t*cnt=calloc(NB+1,4);
  for(size_t j=0;j<N1;j++)for(size_t l=0;l<N2;l++)cnt[((W[0].A[j]^W[1].A[l])>>(32-BB))+1]++;
  for(size_t q=0;q<NB;q++)cnt[q+1]+=cnt[q];
  ent*T=malloc(NT*sizeof(ent)); uint32_t*pos=malloc(NB*4); memcpy(pos,cnt,NB*4);
  for(size_t j=0;j<N1;j++)for(size_t l=0;l<N2;l++){uint32_t key=W[0].A[j]^W[1].A[l];size_t b=key>>(32-BB);T[pos[b]].k=key;T[pos[b]].p=(uint32_t)(j*N2+l);pos[b]++;}
  free(pos); fprintf(stderr,"table %zu built\n",NT);
  size_t N3=W[2].n,N4=W[3].n,N5=W[4].n; unsigned long long matches=0,found=0;
  // precompute W2 trits lazily per match (cheap enough)
  #pragma omp parallel for schedule(dynamic,1) reduction(+:matches,found)
  for(size_t i3=0;i3<N3;i3++){
    uint8_t tr2[82],tr3[41],tr4[41],tr5[82];
    for(size_t i4=0;i4<N4;i4++){uint32_t x34=need^W[2].A[i3]^W[3].A[i4];
      for(size_t i5=0;i5<N5;i5++){uint32_t key=x34^W[4].A[i5]; size_t b=key>>(32-BB);
        for(uint32_t q=cnt[b];q<cnt[b+1];q++){ if(T[q].k!=key)continue; matches++;
          size_t j=T[q].p/N2,l=T[q].p%N2; uint32_t a=S1a[j],bb=S1b[j];
          chunk_trits((unsigned char*)W[1].s[l],16,82,tr2); for(int z=0;z<82;z++)fstep(102+z,tr2[z],&a,&bb);
          chunk_trits((unsigned char*)W[2].s[i3],8,41,tr3); for(int z=0;z<41;z++)fstep(184+z,tr3[z],&a,&bb);
          chunk_trits((unsigned char*)W[3].s[i4],8,41,tr4); for(int z=0;z<41;z++)fstep(225+z,tr4[z],&a,&bb);
          chunk_trits((unsigned char*)W[4].s[i5],16,82,tr5); for(int z=0;z<82;z++)fstep(266+z,tr5[z],&a,&bb);
          if(a!=FA){fprintf(stderr,"BUG a mismatch\n");continue;}
          if(bb==FB){found++;
            #pragma omp critical
            {printf("FOUND TAS{%.16s%.16s%.8s%.8s%.16s\n",W[0].s[j],W[1].s[l],W[2].s[i3],W[3].s[i4],W[4].s[i5]);fflush(stdout);}
          }}}}}
  fprintf(stderr,"a-matches %llu found %llu\n",matches,found);
  return 0;}
