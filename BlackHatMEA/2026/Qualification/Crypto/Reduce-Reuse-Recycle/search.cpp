#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <thread>
#include <vector>
#include <atomic>
#include <algorithm>
#include <openssl/aes.h>

uint64_t forms[160];
thread_local uint64_t bas[48];
unsigned char constants[160], values[48], target[16];
thread_local uint64_t nodes=0, candidates=0;
std::atomic<bool> found{false};
std::atomic<uint64_t> total_nodes{0},total_candidates{0};
// A row stores 48 coefficients plus its right hand side in bit 48.
static constexpr uint64_t MASK=(1ULL<<48)-1;
struct Cat {int n; uint64_t rows[4];};
Cat cats[32][4];

bool push(uint64_t row, int* added, int& cnt) {
    while (row & MASK) {
        int p=63-__builtin_clzll(row&MASK);
        if (bas[p]) row^=bas[p];
        else { bas[p]=row; added[cnt++]=p; return true; }
    }
    return !(row>>48);
}

void check() {
    uint64_t sol=0;
    for(int i=0;i<48;i++) {
        unsigned b=(bas[i]>>48)^__builtin_parityll(bas[i]&sol);
        sol|=uint64_t(b)<<i;
    }
    unsigned char raw[32],key[16];
    for(int i=0;i<32;i++) {
        int v=0;
        for(int j=0;j<5;j++) v|=(__builtin_parityll(forms[5*i+j]&sol)^constants[5*i+j])<<j;
        int c=0x30^(v&15)^((v&16)?0x50:0);
        if (!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return;
        raw[i]=c;
        int n=(c<='9')?c-'0':c-'a'+10;
        if(i%2) key[i/2]|=n; else key[i/2]=n<<4;
    }
    candidates++;
    unsigned char out[16],zero[16]={0};
    AES_KEY aes;
    AES_set_encrypt_key(key,128,&aes);
    AES_encrypt(zero,out,&aes);
    if(!memcmp(out,target,16)) {
        for(int i=0;i<32;i++) putchar(raw[i]); putchar('\n'); fflush(stdout);
        found.store(true,std::memory_order_relaxed);
    }
}

void finish(int rank) {
    // Enumerate the last few free bits in parallel bit planes: each bit of a
    // plane represents one ASCII character, so the domain check covers all
    // 32 characters with a handful of integer operations.
    uint64_t particular=0, dirs[16];
    int n=0;
    for(int i=0;i<48;i++) {
        if(!bas[i]) {dirs[n++]=1ULL<<i;continue;}
        particular|=uint64_t((bas[i]>>48)^__builtin_parityll(bas[i]&particular))<<i;
    }
    for(int k=0;k<n;k++) for(int i=0;i<48;i++)
        if(bas[i]) dirs[k]|=uint64_t(__builtin_parityll(bas[i]&dirs[k]))<<i;
    uint32_t state[5]={0}, flips[16][5]={0};
    for(int i=0;i<32;i++) for(int j=0;j<5;j++) {
        int p=5*i+j;
        state[j]|=uint32_t(__builtin_parityll(forms[p]&particular)^constants[p])<<i;
        for(int k=0;k<n;k++) flips[k][j]|=uint32_t(__builtin_parityll(forms[p]&dirs[k]))<<i;
    }
    for(unsigned x=0;x<(1u<<n);x++) {
        if(x) {int k=__builtin_ctz(x);for(int j=0;j<5;j++) state[j]^=flips[k][j];}
        uint32_t a=state[0],b=state[1],c=state[2],d=state[3],L=state[4];
        if((L&d)|(~L&d&(c|b))|(L&~(c|b|a))|(L&c&b&a)) continue;
        candidates++;
        unsigned char key[16]={0},raw[32],out[16],zero[16]={0};
        for(int i=0;i<32;i++) {
            int v=((a>>i)&1)|(((b>>i)&1)<<1)|(((c>>i)&1)<<2)|(((d>>i)&1)<<3);
            int ch=0x30^v^(((L>>i)&1)?0x50:0);raw[i]=ch;
            int nib=ch<='9'?ch-'0':ch-'a'+10;
            key[i/2]|=nib<<(i%2?0:4);
        }
        AES_KEY aes; AES_set_encrypt_key(key,128,&aes); AES_encrypt(zero,out,&aes);
        if(!memcmp(out,target,16)) {
            if(!found.exchange(true)) {fwrite(raw,1,32,stdout);putchar('\n');fflush(stdout);}
            return;
        }
    }
}

void dfs(int pos,int rank) {
    nodes++;
    if(rank>=38) {finish(rank); return;}
    if(pos==32) {fprintf(stderr,"Unexpected remaining freedom\n"); exit(2);}
    for(int c=0;c<4;c++) {
        int added[4],cnt=0;
        bool ok=true;
        for(int j=0;j<cats[pos][c].n;j++) if(!push(cats[pos][c].rows[j],added,cnt)) {ok=false; break;}
        if(ok) dfs(pos+1,rank+cnt);
        for(int j=0;j<cnt;j++) bas[added[j]]=0;
        if(found.load(std::memory_order_relaxed)) return;
    }
}

int main(int argc,char**argv) {
    FILE* f=fopen(argc>1?argv[1]:"instance.txt","r");
    if(!f) return 2;
    char hex[33]; fscanf(f,"%32s",hex);
    for(int i=0;i<16;i++){unsigned v;sscanf(hex+2*i,"%2x",&v);target[i]=v;}
    for(int i=0;i<160;i++){unsigned long long m;unsigned b;fscanf(f,"%llu %u",&m,&b);forms[i]=m;constants[i]=b;}
    fclose(f);
    for(int i=0;i<32;i++) {
        uint64_t a[5];
        for(int j=0;j<5;j++) a[j]=forms[5*i+j]|(uint64_t(constants[5*i+j])<<48);
        auto row=[&](int b,int v){return a[b]^(uint64_t(v)<<48);};
        cats[i][0]={2,{row(4,0),row(3,0)}};
        cats[i][1]={3,{row(4,1),row(3,0),a[1]^a[2]^(1ULL<<48)}};
        cats[i][2]={4,{row(4,0),row(3,1),row(2,0),row(1,0)}};
        cats[i][3]={4,{row(4,1),row(3,0),a[1]^a[2],a[0]^a[1]^(1ULL<<48)}};
    }
    auto start=std::chrono::steady_clock::now();
    std::atomic<int> next_job{0};
    auto worker=[&](){
        int job;
        while(!found.load(std::memory_order_relaxed)&&(job=next_job.fetch_add(1))<64) {
            memset(bas,0,sizeof(bas));
            int rank=0;bool ok=true;
            for(int i=0;i<3&&ok;i++) {
                int c=(job>>(2*(2-i)))&3, added[4],cnt=0;
                for(int j=0;j<cats[i][c].n;j++) if(!push(cats[i][c].rows[j],added,cnt)) {ok=false;break;}
                rank+=cnt;
            }
            if(ok) dfs(3,rank);
        }
        total_nodes+=nodes;total_candidates+=candidates;
    };
    unsigned count=argc>2?atoi(argv[2]):std::min(16u,std::max(1u,std::thread::hardware_concurrency()));
    std::vector<std::thread> workers;
    for(unsigned i=0;i<count;i++) workers.emplace_back(worker);
    for(auto& t:workers) t.join();
    fprintf(stderr,"nodes=%llu candidates=%llu time=%.3f\n",(unsigned long long)total_nodes.load(),(unsigned long long)total_candidates.load(),std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count());
    return found.load()?0:1;
}
