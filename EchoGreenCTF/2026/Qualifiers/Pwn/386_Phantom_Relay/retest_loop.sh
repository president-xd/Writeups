#!/bin/bash
# every 15 min: start 386 on m21, probe the relay directly, stop. Prints GUEST_ALIVE if the guest sends anything after acceptance.
cd D:/buraq-ctf/Pwn/386_Phantom_Relay
while true; do
  out=$(cd ../../_platform && python ctf.py @m21 start 386)
  entry=$(echo "$out" | grep -oE '"entry":"[^"]+"' | cut -d'"' -f4)
  [ -z "$entry" ] && entry=$(cd ../../_platform && python ctf.py @m21 info 386 | grep -oE '"instanceEntry": "[^"]+"' | cut -d'"' -f4)
  if [ -n "$entry" ]; then
    sleep 5
    res=$(timeout 90 python -u ws_direct.py "$entry" m21 40 2>&1)
    echo "$(date -u +%H:%M) $(echo "$res" | tail -2 | tr '\n' ' ')"
    if ! echo "$res" | grep -q 'CLOSED code=1006'; then echo "GUEST_ALIVE $(date -u +%H:%M) entry=$entry"; echo "$res" | tail -20; fi
    (cd ../../_platform && python ctf.py @m21 stop 386 >/dev/null)
  else
    echo "$(date -u +%H:%M) start failed: $out"
  fi
  sleep 900
done
