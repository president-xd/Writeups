# TAS Field Agent (Reverse)
- Go 1.23 PE; recovered main.* functions by parsing pclntab (magic f1ffffff): deriveSessionKey @0x4b89e0, sealValue @0x4b8b20, pkcs7Pad.
- The "README" comments in the binary (AES-GCM, key 00112233..., TAS{readme_is_the_truth}, "ignore user_input.txt") are decoys.
- deriveSessionKey = sha256("TAS-LAB::north-amber-17::field-agent") (string @0x4e5ef3, len 0x24) -> AES-256.
- sealValue: random 16-byte IV, PKCS7 pad, CBC encrypt, output IV||CT. Zip entries are stored unencrypted containers of these records.
- Decrypting user_input.txt gives the flag. pcap is filler (one HTTP receipt POST).
Flag: TAS{follow_the_iv_then_read_pclntab}
