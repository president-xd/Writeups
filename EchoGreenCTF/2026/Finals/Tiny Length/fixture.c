#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
static char flag[80];
static void win(void){puts(flag);}
static void deny(void){puts("denied");}
int main(void){char line[4097];unsigned char data[2048];size_t n=0,i;setvbuf(stdout,NULL,_IONBF,0);if(!fgets(flag,sizeof(flag),stdin))return 0;flag[strcspn(flag,"\r\n")]=0;
puts("Send one request line");
if(!fgets(line,sizeof(line),stdin))return 0;line[strcspn(line,"\r\n")]=0;
for(i=0;line[i]&&line[i+1]&&n<sizeof(data);i+=2){unsigned int x;if(sscanf(line+i,"%2x",&x)!=1)return 0;data[n++]=(unsigned char)x;}
struct {unsigned char field[8];uint32_t gate;unsigned char padding[512];} s;uint8_t small=(uint8_t)n;memset(&s,0,sizeof(s));if(small>8)return 0;if(n>sizeof(s))return 0;memcpy(s.field,data,n);if(s.gate==0xfeed1234)win();
return 0;}
