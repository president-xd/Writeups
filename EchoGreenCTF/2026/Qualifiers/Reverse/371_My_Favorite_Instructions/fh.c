// fast checker: reads candidate lines from stdin, prints those whose hash == target
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#define TARGET 0x438f781f9d0e8c84ULL
static inline uint32_t xs(uint32_t x){x^=x<<13;x^=x>>17;x^=x<<5;return x;}
static inline uint32_t rol(uint32_t x,int r){return (x<<r)|(x>>(32-r));}
static int trits(const unsigned char*f,uint8_t*tr){
  int k=0;
  for(int j=0;j<4;j++){unsigned c=f[j];for(int q=0;q<5;q++){tr[k++]=c%3;c/=3;}}
  static const int off[5]={4,20,36,44,52},ln[5]={16,16,8,8,16},dg[5]={82,82,41,41,82};
  for(int c=0;c<5;c++){unsigned __int128 v=0;for(int j=ln[c]-1;j>=0;j--)v=(v<<8)|f[off[c]+j];
    for(int q=0;q<dg[c];q++){tr[k++]=(uint8_t)(v%3);v/=3;}}
  return k;
}
static uint64_t fh(const uint8_t*tr){
  uint32_t a=0x91e10da5u,b=0x6d2b79f5u;
  for(uint32_t i=0;i<348;i++){uint32_t t=tr[i];
    a=xs((i*0x45d9f3bu+t+0x9e3779b9u)^a);
    uint32_t f=t==0?(b&3):(t==1?0:1);
    uint32_t g=((a>>11)^f^(i*0x27d4eb2du))&0xffff;
    uint32_t n=((a>>27)+t+(i&7))&31;
    uint32_t h=n?(g&((1u<<n)-1)):0;
    b=xs((a+i)^b^h^(t*0x01010101u)); b=rol(b,7);}
  uint64_t x=((uint64_t)b<<32)|xs(b^a^0xa5c31e27u);
  x^=x>>29; x*=0x9e6c63d0676a9a99ULL; x^=x>>32; return x;
}
int main(int argc,char**argv){
  char line[4096]; uint8_t tr[400]; unsigned long long n=0,ok=0;
  int verbose=argc>1;
  while(fgets(line,sizeof line,stdin)){
    size_t L=strlen(line); while(L&&(line[L-1]=='\n'||line[L-1]=='\r'))line[--L]=0;
    if(L!=68){continue;} n++;
    trits((unsigned char*)line,tr); uint64_t hv=fh(tr);
    if(verbose)printf("%016llx %s\n",(unsigned long long)hv,line);
    if(hv==TARGET){printf("FOUND %s\n",line);fflush(stdout);ok++;}
  }
  fprintf(stderr,"checked %llu (len68), found %llu\n",n,ok);
  return 0;
}
