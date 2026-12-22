// Meet-in-the-middle preimage search at byte 36 (trit 184).
// usage: mitm prefixes.txt suffixes.txt
//   prefix lines: body[0:32]  (32 chars, flag = "TAS{" + body + "}")
//   suffix lines: body[32:63] (31 chars)
// Also: mitm -t  (self-test)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#define TARGET 0x438f781f9d0e8c84ULL
static inline uint32_t xs(uint32_t x){x^=x<<13;x^=x>>17;x^=x<<5;return x;}
static inline uint32_t xsinv(uint32_t x){
  uint32_t y=x; for(int k=0;k<7;k++) y=x^(y<<5); x=y;   // undo <<5
  x=x^(x>>17);                                          // undo >>17
  x=x^(x<<13)^(x<<26);                                  // undo <<13
  return x;}
static inline uint32_t rol(uint32_t x,int r){return (x<<r)|(x>>(32-r));}
static inline uint32_t ror(uint32_t x,int r){return (x>>r)|(x<<(32-r));}
static void chunk_trits(const unsigned char*p,int ln,int dg,uint8_t*out){
  unsigned __int128 v=0; for(int j=ln-1;j>=0;j--)v=(v<<8)|p[j];
  if(ln==8){uint64_t w=(uint64_t)v; for(int q=0;q<dg;q++){out[q]=w%3;w/=3;} return;}
  // 128-bit: split via 3^40
  const uint64_t P40=12157665459056928801ULL; // 3^40
  unsigned __int128 hi=v/P40; uint64_t lo=(uint64_t)(v%P40);
  for(int q=0;q<40;q++){out[q]=lo%3;lo/=3;}
  unsigned __int128 h2=hi; uint64_t hl=(uint64_t)(h2/P40), hm=(uint64_t)(h2%P40);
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
static uint64_t fin(uint32_t a,uint32_t b){
  uint64_t x=((uint64_t)b<<32)|xs(b^a^0xa5c31e27u);
  x^=x>>29; x*=0x9e6c63d0676a9a99ULL; x^=x>>32; return x;}
static void unfin(uint64_t x,uint32_t*pa,uint32_t*pb){
  x^=x>>32;
  uint64_t K=0x9e6c63d0676a9a99ULL,inv=K; for(int k=0;k<6;k++)inv*=2-K*inv;
  x*=inv; x^=(x>>29)^(x>>58);
  uint32_t b=x>>32; uint32_t lo=(uint32_t)x; *pb=b; *pa=xsinv(lo)^b^0xa5c31e27u;}
static uint8_t TR[348];
static uint32_t FA,FB; // final state
// prefix trits
static void fwd_state(const char*body32,uint32_t*pa,uint32_t*pb){
  uint8_t tr[184]; const unsigned char pre[4]={'T','A','S','{'};
  int k=0; for(int j=0;j<4;j++){unsigned c=pre[j];for(int q=0;q<5;q++){tr[k++]=c%3;c/=3;}}
  chunk_trits((const unsigned char*)body32,16,82,tr+20);
  chunk_trits((const unsigned char*)body32+16,16,82,tr+102);
  uint32_t a=0x91e10da5u,b=0x6d2b79f5u;
  for(uint32_t i=0;i<184;i++)fstep(i,tr[i],&a,&b);
  *pa=a;*pb=b;}
// backward: suffix 31 chars -> list of states at trit 184
static int nback; static uint64_t backs[1<<16];
static uint8_t btr[348];
static void bdfs(int i,uint32_t a1,uint32_t b1){
  if(i<184){ if(nback<(1<<16)) backs[nback++]=((uint64_t)a1<<32)|b1; return; }
  uint32_t t=btr[i];
  uint32_t a0=xsinv(a1)^((uint32_t)i*0x45d9f3bu+t+0x9e3779b9u);
  uint32_t X=xsinv(ror(b1,7)); uint32_t Y=X^(a1+(uint32_t)i)^(t*0x01010101u);
  uint32_t n=((a1>>27)+t+((uint32_t)i&7))&31; uint32_t mask=n?((1u<<n)-1):0;
  if(t){ uint32_t g=((a1>>11)^(t-1)^((uint32_t)i*0x27d4eb2du))&0xffff; bdfs(i-1,a0,Y^(g&mask)); }
  else { uint32_t g0=((a1>>11)^((uint32_t)i*0x27d4eb2du))&0xffff;
    for(uint32_t lo=0;lo<4;lo++){ uint32_t h=(g0^lo)&mask; uint32_t b0=Y^h; if((b0&3)==lo) bdfs(i-1,a0,b0);} }
}
static int back_states(const char*suf31){
  unsigned char s[32]; memcpy(s,suf31,31); s[31]='}';
  chunk_trits(s,8,41,btr+184); chunk_trits(s+8,8,41,btr+225); chunk_trits(s+16,16,82,btr+266);
  nback=0; bdfs(347,FA,FB); return nback;}
typedef struct{uint64_t k;uint32_t idx;}ent;
static int cmpe(const void*x,const void*y){uint64_t a=((ent*)x)->k,b=((ent*)y)->k;return a<b?-1:a>b;}
static char*readall(const char*fn,size_t*n){FILE*f=fopen(fn,"rb");if(!f){perror(fn);exit(1);}fseek(f,0,2);*n=ftell(f);fseek(f,0,0);char*b=malloc(*n+1);fread(b,1,*n,f);b[*n]=0;fclose(f);return b;}
int main(int argc,char**argv){
  unfin(TARGET,&FA,&FB);
  if(argc>1&&!strcmp(argv[1],"-t")){
    // self test: random flag, compare forward hash and backward reachability
    const char*fl="TAS{kQMM2FhlSBO4fEYFho5azaRrlTdxPsRx6ue7npnjATDcm6d4hPe25PNGBdT9MK0}";
    uint32_t a,b; fwd_state(fl+4,&a,&b);
    unsigned char s[32]; memcpy(s,fl+36,32);
    uint8_t tr[348]; chunk_trits(s,8,41,tr+184); chunk_trits(s+8,8,41,tr+225); chunk_trits(s+16,16,82,tr+266);
    uint32_t a2=a,b2=b; for(uint32_t i=184;i<348;i++)fstep(i,tr[i],&a2,&b2);
    printf("hash %016llx\n",(unsigned long long)fin(a2,b2));
    uint32_t sa=FA,sb=FB; FA=a2;FB=b2; int m=back_states(fl+36); int ok=0;
    for(int j=0;j<m;j++) if(backs[j]==(((uint64_t)a<<32)|b)) ok=1;
    printf("back states %d contains fwd: %d\n",m,ok); FA=sa;FB=sb;
    uint32_t ta,tb; unfin(fin(0x12345678,0x9abcdef0),&ta,&tb); printf("unfin %08x %08x\n",ta,tb);
    return 0;}
  if(argc<3){fprintf(stderr,"usage\n");return 1;}
  size_t np; char*pb=readall(argv[1],&np);
  size_t cap=1<<20,cnt=0; ent*E=malloc(cap*sizeof(ent)); char**P=malloc(cap*sizeof(char*));
  for(char*l=pb;*l;){char*e=strchr(l,'\n'); if(e)*e=0; size_t L=strlen(l); if(L&&l[L-1]=='\r')l[--L]=0;
    if(L==32){ if(cnt==cap){cap*=2;E=realloc(E,cap*sizeof(ent));P=realloc(P,cap*sizeof(char*));}
      uint32_t a,b; fwd_state(l,&a,&b); E[cnt].k=((uint64_t)a<<32)|b; E[cnt].idx=cnt; P[cnt]=l; cnt++; }
    if(!e)break; l=e+1;}
  qsort(E,cnt,sizeof(ent),cmpe);
  fprintf(stderr,"prefixes %zu\n",cnt);
  size_t ns; char*sb=readall(argv[2],&ns); size_t scnt=0,alive=0,tot=0,found=0;
  for(char*l=sb;*l;){char*e=strchr(l,'\n'); if(e)*e=0; size_t L=strlen(l); if(L&&l[L-1]=='\r')l[--L]=0;
    if(L==31){ scnt++; int m=back_states(l); if(m)alive++; tot+=m;
      for(int j=0;j<m;j++){ size_t lo=0,hi=cnt; while(lo<hi){size_t md=(lo+hi)/2; if(E[md].k<backs[j])lo=md+1; else hi=md;}
        while(lo<cnt&&E[lo].k==backs[j]){ printf("FOUND TAS{%.32s%.31s}\n",P[E[lo].idx],l); fflush(stdout); found++; lo++; } } }
    if(!e)break; l=e+1;}
  fprintf(stderr,"suffixes %zu alive %zu states %zu found %zu\n",scnt,alive,tot,found);
  return 0;}
