
## 12:30 UTC — remote is broken (organiser side)
Direct websocket test (ws_direct.py, no TCP bridge) on 386 (x2) and 387: frames accepted ("Relay accepted. Starting isolated guest.")
then the backend closes the TCP connection ~1.2 s later (WebSocket close 1006, no data). The earlier "silent guest" was an
artifact of our old TCP bridge not propagating the remote close (fixed in ctf.py proxy). The guest never starts remotely,
so no exploit can be delivered. Locally the same image boots in ~8 s. 0 solves by any team. Re-test later with:
  python ws_direct.py <entry> <acct> 30
