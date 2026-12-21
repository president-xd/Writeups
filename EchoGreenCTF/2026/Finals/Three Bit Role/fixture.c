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
n=strlen(line);memcpy(data,line,n<sizeof(data)?n:sizeof(data));
struct {unsigned int role:3;} s;unsigned int requested=(unsigned int)strtoul(line,NULL,10);if(requested==7)return 0;s.role=requested;if(s.role==7)win();
return 0;}
