# SecureTunnel Protocol Specification — Version 2

> This document supersedes all previous STP specifications.

## 1. Overview

The SecureTunnel Protocol (STP) provides authenticated, encrypted
communication between clients and the STP Gateway. Version 2 introduces
a modern key derivation function and mandatory safe-prime Diffie-Hellman
groups.

## 2. Session Lifecycle

Each session proceeds through the following phases:

```
Client                              Server
  |---- HELLO client_version=2 ----->|
  |<--- PARAMS group_id p g ---------|
  |---- KEYEX client_pub ----------->|
  |<--- KEYEX server_pub ------------|
  |---- DATA seq=1 iv ct mac ------->|
  |<--- DATA seq=2 iv ct mac --------|
  |           ...                    |
  |---- CLOSE --------------------->|
```

## 3. Message Format

All messages are UTF-8 text lines prefixed with the session identifier:

```
[SESSION <session_id>] <COMMAND> <key=value ...>
```

### 3.1 HELLO

```
[SESSION <id>] HELLO client_version=2
```

Initiates a session. The server selects protocol parameters based on
the client version.

### 3.2 PARAMS

```
[SESSION <id>] PARAMS group_id=<name> p=<hex> g=<hex>
```

The server provides the Diffie-Hellman group parameters.

### 3.3 KEYEX

```
[SESSION <id>] KEYEX client_pub=<hex>
[SESSION <id>] KEYEX server_pub=<hex>
```

Both parties exchange ephemeral DH public keys.

### 3.4 DATA

```
[SESSION <id>] DATA seq=<n> iv=<hex> ct=<hex> mac=<hex>
```

- **iv**: 16-byte initialisation vector (hex-encoded)
- **ct**: AES-256-CBC ciphertext (hex-encoded, PKCS7 padded)
- **mac**: HMAC-SHA256 over `iv || ct` using the session key (hex-encoded)

### 3.5 CLOSE

```
[SESSION <id>] CLOSE
```

## 4. Key Exchange

STPv2 uses Diffie-Hellman key exchange with safe-prime groups.

```
shared_secret = g^(a*b) mod p
```

where `a` and `b` are the client and server private keys.

## 5. Key Derivation (v2)

STPv2 derives session keys using HKDF-SHA256:

```
session_key = HKDF-SHA256(
    ikm   = shared_secret_bytes,     # big-endian, minimal length
    salt  = session_id_bytes,         # ASCII encoding of session ID
    info  = b"STPv2-session-key",
    length = 32
)
```

### 5.1 HKDF Details

- **Extract:** `PRK = HMAC-SHA256(salt, IKM)`
- **Expand:** `T(1) = HMAC-SHA256(PRK, info || 0x01)`, output first 32 bytes.

## 6. Encryption

- **Algorithm:** AES-256-CBC
- **Padding:** PKCS7
- **IV:** Randomly generated per message, transmitted in the DATA line.

## 7. Message Authentication

```
mac = HMAC-SHA256(session_key, iv || ciphertext)
```

The receiver MUST verify the MAC before decryption.

## 8. Supported DH Groups

| Group   | Type       | Status     |
|---------|------------|------------|
| beta    | Safe prime | Active     |

## 9. Security Considerations

- Only safe-prime groups SHALL be used.
- Session keys MUST NOT be reused across sessions.
- Implementations SHOULD enforce a maximum session duration of 3600s.

---
*STP Specification v2.0 — Confidential*
