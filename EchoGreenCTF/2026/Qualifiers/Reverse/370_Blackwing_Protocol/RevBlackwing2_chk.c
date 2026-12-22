// reads inner phrases (31 chars) one per line from stdin, prints accepted
#include <stdio.h>
#include <stdint.h>
#include <string.h>
typedef uint32_t u32;
static inline u32 rol(u32 x, int n){ n&=31; return n? (x<<n)|(x>>(32-n)) : x; }
int main(){
  u32 S[36],K[36],P[36]; u32 s=0x91e10da5u,k=0,p=0x71;
  for(int i=0;i<36;i++){ s^=s<<13; s^=s>>17; s^=s<<5; S[i]=s; K[i]=k; P[i]=p; k+=0x45d9f3bu; p+=0x3d; }
  char line[256], in[40]; unsigned long n=0;
  while(fgets(line,sizeof line,stdin)){
    line[strcspn(line,"\r\n")]=0;
    if(strlen(line)!=31) continue; n++;
    memcpy(in,"TAS{",4); memcpy(in+4,line,31); in[35]='}';
    u32 T[8]={0},h=0x9e3779b9u,d=0x243f6a88u;
    for(int i=0;i<36;i++){ u32 s=S[i]; int sel=((d>>11)^K[i]^s)&3; int idx=((s>>27)+5*i)&7; int sh=(i&3)*8;
      u32 b=((u32)(i*i+0x29)^(unsigned char)in[i]^P[i]^(s>>sh))&0xff; u32 t=T[idx],v;
      if(sel==0) v=(rol(h,i%31+1)+t+b)^(s>>9); else if(sel==1) v=rol((b<<sh)^t,(s&15)+1);
      else if(sel==2) v=(t*0x45d9f3bu)^(h+b); else v=((b+i)*0x27d4eb2du)^t;
      T[idx]=v; u32 e=(b*0x01010101u)^d^v; d=rol(e,i%23+3)+0x7f4a7c15u; h=(rol(s+d,i%29+1)^h)+0x6a09e667u; }
    u32 a=d,acc=0; for(int j=0;j<8;j++){ u32 x=(T[j]+acc)^a; x=rol(x,5+j); acc+=0x9e3779b9u; a=h+x; }
    if(a==0xbdcd40b2u) printf("HIT TAS{%s}\n",line);
  }
  fprintf(stderr,"tested %lu\n",n);
}
