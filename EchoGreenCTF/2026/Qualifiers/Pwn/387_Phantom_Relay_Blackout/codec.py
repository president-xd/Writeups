"""Python reimplementation of frame-codec (386: 16-byte frame, 387: 24-byte frame) and its inverse."""


def rol8(x, r):
    r &= 7
    return ((x << r) | (x >> (8 - r))) & 0xFF


def _params(n):
    if n == 16:
        return 0x39, 0, 1
    if n == 24:
        return 0xA7, 3, 5
    raise ValueError("frame must be 16 or 24 bytes")


def encode(nonce: bytes, frame: bytes) -> bytes:
    n = len(frame)
    acc, start, step = _params(n)
    out = bytearray(n)
    prev = nonce[0]
    add = 0
    for i in range(n):
        nxt = nonce[(i + 1) & 7]
        rot = (nxt + i) % 7 + 1
        out[(start + step * i) % n] = rol8(frame[i] ^ acc ^ prev, rot)
        acc = (acc + add + frame[i] + nonce[(i + 3) & 7]) & 0xFF
        add += 0x11
        prev = nxt
    return bytes(out)


def decode(nonce: bytes, enc: bytes) -> bytes:
    n = len(enc)
    acc, start, step = _params(n)
    frame = bytearray(n)
    prev = nonce[0]
    add = 0
    for i in range(n):
        nxt = nonce[(i + 1) & 7]
        rot = (nxt + i) % 7 + 1
        frame[i] = rol8(enc[(start + step * i) % n], 8 - rot) ^ acc ^ prev
        acc = (acc + add + frame[i] + nonce[(i + 3) & 7]) & 0xFF
        add += 0x11
        prev = nxt
    return bytes(frame)


if __name__ == "__main__":
    import os
    for L in (16, 24):
        for _ in range(1000):
            no, fr = os.urandom(8), os.urandom(L)
            assert decode(no, encode(no, fr)) == fr
    print("ok")
