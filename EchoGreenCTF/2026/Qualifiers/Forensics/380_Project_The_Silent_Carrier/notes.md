# 380 Silent Carrier — NO flag format in package (README says "submit each stage flag" but no stage list). All candidates are format guesses.
Facts: Kingston DataTraveler 3.0, serial H887507&0, vol {2C593AF5-5988}, E:, install 08:42, connect 08:52,
OPEN E: 08:59, recycle-bin delete of C:\Confidential copy 09:00, COPY C:->E: 09:03, disconnect 09:15 (2026-10-18 PKT = UTC+5),
user sana.m session S-104, Meridian_Research_Proposal.docx 48321 bytes. Decoys: SanDisk Z67815 (approved), Generic GEN-102657, omar.q/S-105, sana.k/S-099.
UTC equivalents: install 03:42Z, connect 03:52Z, open 03:59Z, delete 04:00Z, copy 04:03Z, disconnect 04:15Z.

## Ranked candidates (final timeline)
1. TAS{TIMELINE_H887507&0_sana.m_S-104_2026-10-18_09:03}
2. TAS{TIMELINE_H887507&0_sana.m_2026-10-18T04:03:00Z}
3. TAS{TIMELINE_H887507&0_0852_0903_0915}
4. TAS{TIMELINE_H887507&0_2026-10-18_08:52_09:03_09:15}
5. TAS{EXFIL_H887507&0_sana.m_S-104_Meridian_Research_Proposal.docx}
6. TAS{H887507&0_sana.m_S-104_0903}
7. TAS{TIMELINE_H887507&0_sana.m_0903}
8. TAS{TIMELINE_H887507&0_sana.m_0403Z}
## Possible stage flags (if checker takes any): TAS{DEVICE_H887507&0}, TAS{VOLUME_{2C593AF5-5988}}, TAS{USER_sana.m_S-104}

## Generator (deep dive)
Python random.Random(2026) getrandbits(32) stream: idx24 randint(100000,999999)=887507 (Kingston), idx25-26 unknown (randint6 would be 910625, 715011),
idx27 randint(10000,99999)=67815 (SanDisk serial Z67815), idx28=41448 (SanDisk instance), idx29 randint6=102657 (GEN serial), idx30=744039 (GEN instance),
idx31 unknown (0x14aa4e71), idx32 randint(0x10000000,0xFFFFFFFF)=0x2C593AF5, idx33 randint(0x1000,0xFFFF)=0x5988 -> volume {2C593AF5-5988}.
Sizes 48321/1290, WS-640, sessions not cleanly found in stream. 377 uses idx0-5 of the same stream.

## Submission status (52/55 used, all WrongAnswer — see submit_results.txt)
Tried: TIMELINE_/USB_/bare prefixes; serial with &0 / without; user sana.m, S-104, WS-640, E:, volume; PKT and UTC times (HHMM, HHMMSS, ISO, date-compact);
connect/copy/disconnect triples; bare stage flags (TAS{H887507&0}, TAS{H887507&0_E}, TAS{sana.m_S-104}). Stage flags are NOT accepted -> only the final, format-unknown flag.
Package re-checked: no zip comment/extra fields, LNKs minimal (only relative path, zero timestamps, no LinkInfo/Tracker block), no hidden whitespace/unicode.
Blocker: no flag-format spec anywhere; 0/123 teams solved (same for sibling light-generator packages 377/379).

## Official format sheet: TAS{<lowercase keyword>_<14-char lowercase hex>}
Tried (all Wrong): {timeline,usb,carrier,kingston,exfil,device}_ + getrandbits(56)@idx25 (96263ac5e818fa) and randbytes(7)@25 (fa18e8c53a2696);
k_sha256(k+'2026')[:14] for timeline/usb/carrier/kingston/exfil/device/copy/flag/final/sana; timeline_ + getrandbits(56)@0,8,42 (51c9bc1e7ea419, e255ac1a466884, 507195adec6f11),
sha256(file_activity.csv)[:14] e383c87debad03, sha256(research_document.lnk)[:14] 5ee2f33494e729.
Untried ideas: gb56@34 1919e9d11745ad, @44 65b00a35d14880; sha256/md5 of other evidence files (list via script); sha256 of canonical timeline strings.
