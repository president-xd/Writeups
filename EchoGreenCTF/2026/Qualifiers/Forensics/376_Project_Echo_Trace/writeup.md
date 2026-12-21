# Project Echo Trace (Forensics)

1. **Authentic recording**: REC_B.wav has a BWF `bext` chunk (originator "ZX-R2 Field Recorder", reference `ZXR2-D00CF85A-74F30195`, origination 2026-04-13 04:42:01 UTC, "Field recording - unprocessed"). REC_A.wav is an Audacity 3.4.2 export with a forged recorder reference in its LIST/ICMT. Its SHA256 matches the edit log's `output_file_sha256`. -> `TAS{ORIG_D00CF85A_74F30195}`
2. **Hidden message**: the spectrogram of REC_B from 30 to 39 s spells "KEY GOLDCREST / REF 19AFF8". -> `TAS{SPEC_GOLDCREST_19AFF8}`
3. **Photo**: IMG_3863.jpg DateTimeOriginal is 09:42:27+05:00, which is 04:42:27 UTC (GPS time agrees). That is 26 s after the recording start, and the shutter click shows up at 26.09 s. Body serial PXEFAF7C90. -> `TAS{SHUTTER_T26_7C90}`
4. **Appended data**: export_preview.png has 939 bytes after IEND: `ETRC1` + 00 + u32 BE length (925) + 4-byte checksum, then zlib data XORed with `GOLDCREST`. It decodes to a JSON Audacity edit log with session_token 3DD0136C. -> `TAS{PAYLOAD_3DD0136C}`
5. **Attribution**: the edit log names WS-6602, account svc-media and export time 08:37:11Z. The USB shows REC_A created at 08:37:11. The svc-media session on WS-6602 ran 08:08:15-08:39:11. WS-6602 is in the Finance Annex (door FA-02), and its owner E6949 was on leave. The only badge holder inside FA-02 during the session was E3583 (IN 07:58:09, OUT 08:51:17); E3583's phone also took IMG_3973 at 08:20. -> **`TAS{ATTRIB_E3583_WS-6602_0837}`**

Solver: `solve.py`
