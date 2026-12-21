# Protocol Archaeology

- The config file still lists the deprecated DH group "alpha". Its p-1 is smooth (largest factor ~1e11), so discrete logs are easy with Pohlig-Hellman.
- v1 sessions (HELLO client_version=1) use alpha. The maintenance notes give the v1 KDF: key = SHA256(shared_secret_bytes || session_id_ascii).
- For each alpha session: recover the client private key with sympy discrete_log, compute shared = server_pub^a mod p, derive the key, check the HMAC, then AES-256-CBC decrypt.
- Session a7f3055d, seq 2: `CLASSIFIED: TAS{pr0t0c0l_v1_p0hl1g_h3llm4n_f0r3v3r} [END TRANSMISSION]`

Flag: `TAS{pr0t0c0l_v1_p0hl1g_h3llm4n_f0r3v3r}`
