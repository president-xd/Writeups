# Project Silent Packet (Forensics 378)
- DNS: decoys = metrics-collector.test base32 telemetry (RSC-WKS-014), vendorsoft-updates.test (NXDOMAIN). Real: `static.mirrorcdn-global.test` -> 203.0.113.13, queried only by 10.20.1.132.
- 10.20.1.132 was leased via DHCP to MAC 3c:52:82:67:6c:c1 (DHCP hostname DESKTOP-QXRZRR8); inventory maps that MAC to RSC-WKS-019 (CMDB IP 10.20.1.132 belongs to stale WKS-054 record, which released it).
- HTTP C2 `/api/v1/task` gives protocol: SPK1 on 8443, frame `SK|ver|type|seq(2)|len(2)|crc32|data`, types data/pad/trailer, enc xor4, key from TXT `cfg.static.mirrorcdn-global.test` `k=N75D3EY=` (base32 -> 6ffa3d93).
- Reassemble client stream of 10.20.1.132:55780->203.0.113.13:8443 by seq (2 retransmits, out-of-order segments): 22476 bytes; 22 DATA frames, 4 pad frames, 1 trailer. XOR-decrypt, CRC32 verifies plaintext, sort by seq -> PDF (sha256 6ace2582... matches trailer). Doc ID RSCH-4063-KY.
- First DNS query 09:05:38 UTC, transfer SYN 09:11:51 UTC, first DATA seqs in stream order 05,02,00,01.
Final: TAS{RSC-WKS-019_203.0.113.13_090538_091151_05-02-00-01}
Script: solve.py (scapy).
