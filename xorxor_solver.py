#!/usr/bin/env python3
# xorxor solver - copyable script
from binascii import unhexlify


# Given hex values
k1_hex    = "3c3f0193af37d2ebbc50cc6b91d27cf61197"
k21_hex   = "ff76edcad455b6881b92f726987cbf30c68c"
k23_hex   = "611568312c102d4d921f26199d39fe973118"
k1234_hex = "91ec5a6fa8a12f908f161850c591459c3887"
f45_hex   = "0269dd12fe3435ea63f63aef17f8362cdba8"


# helper: XOR two byte-strings (zip truncates to shortest; inputs are same length here)
def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


# convert hex to bytes
k1    = unhexlify(k1_hex)
k21   = unhexlify(k21_hex)
k23   = unhexlify(k23_hex)
k1234 = unhexlify(k1234_hex)
f45   = unhexlify(f45_hex)


# recover keys using the provided relations
KEY1 = k1
KEY2 = xor_bytes(k21, KEY1)           # KEY2 = k21 ^ KEY1
KEY3 = xor_bytes(k23, KEY2)           # KEY3 = k23 ^ KEY2
# KEY4 = k1234 ^ KEY1 ^ KEY3 ^ KEY2
tmp  = xor_bytes(k1234, KEY1)
tmp  = xor_bytes(tmp, KEY3)
KEY4  = xor_bytes(tmp, KEY2)


# X = f45 ^ KEY4 = FLAG ^ repeated(KEY5)
X = xor_bytes(f45, KEY4)


# Known flag prefix (per assignment): "cry{"
known_prefix = b"cry{"
if len(X) < 4:
    raise SystemExit("Unexpected: data too short to deduce KEY5.")


# derive 4-byte KEY5 from first 4 bytes
key5_bytes = bytes(X[i] ^ known_prefix[i] for i in range(4))


# expand KEY5 to full length (repeating cyclically)
repeated_key5 = (key5_bytes * ((len(X) + 3) // 4))[:len(X)]


# recover full flag
FLAG = xor_bytes(X, repeated_key5)


# output results
print("Derived KEY5 (hex):", key5_bytes.hex())
try:
    print("Recovered FLAG:", FLAG.decode())
except UnicodeDecodeError:
    print("Recovered FLAG (bytes):", FLAG)
