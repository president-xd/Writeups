import math
from hashlib import sha256
from collections import namedtuple

# Cryptography module or custom AES-CBC decryption
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

p = 30147047372537667543227596509433268914148160199933678584277532878812522173123
a = 4295866710341558381730993001337260151326704354119856057045858346018488917551
b = 27915475329982779370228189153614202544988456477009880605661666567636553859719
x0 = 28681707882171910318735755084384649303003217724290723820373646857737676416087

# Curve points representation
Point = namedtuple("Point", "x y")
O = "Origin"

G = Point(
    23660607485931404474159157392651047549672758508793488070957915230753900420346,
    8315837926899275371387974820365523190632259447349013169853248963499139967386
)
Q = Point(
    20730353746771923164183855546918927514052200667457888753036022790610499001387,
    11023214354676535187264261449659989136982591573877538141550684119908521037491
)
P = Point(
    16661893300385393873168299612904527389254804345363326945433170387510525597777,
    10748783436092281707269388140779922183841038594517620816106589836924805342512
)

# Helper arithmetic functions
def inverse(n, p):
    return pow(n, p - 2, p)

def point_inverse(Pt):
    if Pt == O:
        return Pt
    return Point(Pt.x, -Pt.y % p)

def point_addition(Pt1, Pt2):
    if Pt1 == O:
        return Pt2
    elif Pt2 == O:
        return Pt1
    elif Pt2 == point_inverse(Pt1):
        return O
    else:
        if Pt1 == Pt2:
            lam = (3 * Pt1.x**2 + a) * inverse(2 * Pt1.y, p)
            lam %= p
        else:
            lam = (Pt2.y - Pt1.y) * inverse((Pt2.x - Pt1.x), p)
            lam %= p
    Rx = (lam**2 - Pt1.x - Pt2.x) % p
    Ry = (lam * (Pt1.x - Rx) - Pt1.y) % p
    return Point(Rx, Ry)

def double_and_add(Pt, n):
    Q_pt = Pt
    R_pt = O
    while n > 0:
        if n % 2 == 1:
            R_pt = point_addition(R_pt, Q_pt)
        Q_pt = point_addition(Q_pt, Q_pt)
        n = n // 2
    return R_pt

# Factorization of p - 1
factors = [2, 2757875111, 2879985937, 2881450211, 2936391401, 3533373847, 3753286421, 3997403287, 4231024097]
N = p - 1

# Map points to multiplicative group
d = (3 * x0) % p
s_param = pow(d, (p + 1) // 4, p)

def map_point(Pt):
    if Pt == O:
        return 1
    X = (Pt.x - x0) % p
    y = Pt.y
    num = (y - s_param * X) % p
    den = (y + s_param * X) % p
    return (num * inverse(den, p)) % p

g = map_point(G)
h = map_point(Q)

# Solve BSGS for a single prime factor q
def bsgs(g, h, q, p):
    m = int(math.ceil(math.sqrt(q)))
    lookup = {}
    curr = 1
    for j in range(m):
        lookup[curr] = j
        curr = (curr * g) % p
    
    g_neg_m = inverse(pow(g, m, p), p)
    curr = h
    for i in range(m):
        if curr in lookup:
            return i * m + lookup[curr]
        curr = (curr * g_neg_m) % p
    return None

# Extended Euclidean Algorithm
def ext_gcd(a, b):
    if b == 0:
        return 1, 0, a
    x, y, g_val = ext_gcd(b, a % b)
    return y, x - (a // b) * y, g_val

# Chinese Remainder Theorem
def crt(remainders, moduli):
    total_mod = 1
    for m in moduli:
        total_mod *= m
    
    x = 0
    for r, m in zip(remainders, moduli):
        M_i = total_mod // m
        inv, _, _ = ext_gcd(M_i, m)
        x = (x + r * M_i * inv) % total_mod
    return x

# Main solver logic
def main():
    print("[*] Starting Pohlig-Hellman...")
    remainders = []
    for q in factors:
        exponent = N // q
        g_proj = pow(g, exponent, p)
        h_proj = pow(h, exponent, p)
        
        if g_proj == 1:
            rem = 0
        else:
            rem = bsgs(g_proj, h_proj, q, p)
            if rem is None:
                print(f"[-] BSGS failed for factor {q}!")
                return
        print(f"  x = {rem} (mod {q})")
        remainders.append(rem)

    client_secret = crt(remainders, factors)
    print(f"[+] Recovered Client Secret Key: {client_secret}")

    # Compute shared point S = client_secret * P
    S_point = double_and_add(P, client_secret)
    print(f"[+] Computed Shared Point S: {S_point}")

    # Derive AES key
    shared_key = sha256(str(S_point.x).encode()).digest()[:16]
    print(f"[+] Derived AES Key (hex): {shared_key.hex()}")

    # Decrypt ciphertext
    iv = bytes.fromhex("44c475dbf81e17fa8bcc09d7ddfe830b")
    ciphertext = bytes.fromhex("8197868540e97e3cb3e5ae30d610eae0c6d4b8462cb431b0aa4ff7a793b5831a9b3548dcdf7cb6c2d9945f2df3b45846e63bd7e940749794a98d44a62ebfeacd")

    if HAS_CRYPTOGRAPHY:
        cipher = Cipher(algorithms.AES(shared_key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        # Remove PKCS7 padding
        padding_len = plaintext[-1]
        flag = plaintext[:-padding_len]
        print(f"[+] Decrypted Flag: {flag.decode()}")
    else:
        # Fallback to manual decryption using openssl if cryptography library is missing
        print("[-] python 'cryptography' package is missing.")
        print("    You can decrypt using openssl:")
        print(f"    echo -n 8197868540e97e3cb3e5ae30d610eae0c6d4b8462cb431b0aa4ff7a793b5831a9b3548dcdf7cb6c2d9945f2df3b45846e63bd7e940749794a98d44a62ebfeacd | xxd -r -p | openssl enc -aes-128-cbc -d -K {shared_key.hex()} -iv 44c475dbf81e17fa8bcc09d7ddfe830b")

if __name__ == "__main__":
    main()
