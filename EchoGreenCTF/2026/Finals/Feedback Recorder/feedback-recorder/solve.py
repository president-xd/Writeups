import json

target = json.loads(open('target.json').read())
k = [223, 224, 159, 83, 14, 182, 235, 156, 106, 190, 14, 235, 66, 136, 222, 52, 30, 64, 93, 146, 30, 91, 79, 241, 90, 63, 196, 7, 69, 85, 93, 38, 92, 206, 6, 156, 5, 35, 189, 249, 19, 224, 172, 186, 96, 12, 238, 136, 201, 149, 197, 156, 172, 182, 185, 143, 198, 53, 3, 218, 68, 29, 1, 245, 185, 49, 223, 198, 239]
s_init = 2044426339 & 255

plaintext = []
prev_s = s_init
for i in range(69):
    x = target[i] ^ prev_s ^ k[i]
    plaintext.append(x)
    prev_s = target[i]

flag = bytes(plaintext).decode()
print(flag)
