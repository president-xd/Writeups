cd /mnt/d/buraq-ctf/Reverse/370_Blackwing_Protocol
gcc -O3 -march=native -fopenmp -o dfs2 dfs2.c
for p in the_blackwing_ blackwing_ the_ follow_the_ the_wind_ blackwing_protocol_ the_relay_ trust_the_ dont_trust_the_ never_trust_the_ the_strings_ strings_ the_blackwing_remembers_ the_blackwing_turns_ ignore_the_ ; do echo "== $p"; ./dfs2 v3k.txt 3 $p; done
