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
struct {unsigned char storage[16];uint32_t gate;} s;unsigned int count;uint16_t size;memset(&s,0,sizeof(s));if(n<2)return 0;count=data[0]|(data[1]<<8);size=(uint16_t)(count*16);if(size>16)return 0;if(n-2>sizeof(s))n=sizeof(s)+2;memcpy(s.storage,data+2,n-2);if(s.gate==0x77aa55cc)win();
return 0;}
