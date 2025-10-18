#!/usr/bin/env python3
# solve_diffie_rsa.py
# Solve "diffie-rsa" challenge (verbose)


from binascii import unhexlify
import math


# --- Given public values (from the challenge output) -----------------------
e = 3
n = 15759615042180649041596658287668414489189077112235860100211911115250431302849683276285731106548115937638289979087969524234208611870710633515079991373663766423874055118662541824187955220440397928304236310603796796313625606897016057576744677359943486392344503145709579678674348318782229297647714174217516018694539007160608944430937034544250573079612716803553232903441662736871400867227470549648830376257722171953827226464889796516771624865677860133545288603942196828709012321175773472875667188338169400264134585468501056099033472619127264375071663751561759303474430334279790862834581749708954285104699644046613927076737
c = 2344291097829188983579466594189698282383664262684774986896537805572522683128055047748300247696394242490422027188454859807664457337978658793000777936459309009372856166671075431096156773955444505970263472075618053238322211277550632944972952128574619481153303321045511668987706883106816408769713058690096813388100618801583589770113565361941160389675526436558849335309158887629222188384623313561824109056628841144631219564014897602033727802336373408793274102135597864
p_dh = 27418193655772318021836560801851416050692903432601761932322590631270856398846653223338769831601648160706338272455764128686694641329287363057124701884832655950429213044756229849133583778169948663310001940172285290324913736206656993532304071874389264706939842819610194020225775853088482880701572674061964002978113499344301009342814017383033244358886218297201525801832550215845980216778276302227039948212464281320312461226020648259134986770846870958550047603251642455520856609564172643782801942407985734762749720889604382796256436877614065358000405891185557651690273462831344090087006816576227532248090921032709043449811
g = 12050955267775767537568470242064572761840816042113877738976273507498444199871887767403180170097289251517250563450741923892010644458668065104572122677069707
A = 4454616487663596538806517973478271079131182042349146941797659062793031468845492590250220972656964845848862358234779851686655635425033976780511424646136324
B = 4124156168261670138441671835404469967345593457632202994459118983978680881665901731998435347814290648119083726613759685795578080384055344519189024908147976


# --- Utilities -------------------------------------------------------------
def int_to_bytes(i: int) -> bytes:
    # convert non-negative int to minimal bytes
    if i == 0:
        return b"\x00"
    length = (i.bit_length() + 7) // 8
    return i.to_bytes(length, 'big')


def bytes_printable(b: bytes) -> str:
    try:
        return b.decode()
    except:
        return ''.join(chr(x) if 32 <= x < 127 else '.' for x in b)


def integer_nth_root(x: int, nroot: int):
    """
    Return (root, exact) where root = floor(x ** (1/nroot)) and exact indicates if root**nroot == x
    Uses integer binary search.
    """
    if x < 0:
        raise ValueError("x must be non-negative")
    if x == 0:
        return 0, True
    lo = 0
    hi = 1 << ((x.bit_length() + nroot - 1) // nroot + 1)  # safe high bound
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        p = pow(mid, nroot)
        if p == x:
            return mid, True
        if p < x:
            lo = mid
        else:
            hi = mid
    return lo, pow(lo, nroot) == x


# --- Step 1: Reconstruct b (because B = g ^ b  => b = g ^ B) ----------------
# Note: ^ is bitwise XOR (not pow), so it's invertible: b = g ^ B
b_recovered = g ^ B
print("Step 1: Recover b from B = g ^ b")
print("  g (hex) =", hex(g))
print("  B (hex) =", hex(B))
print("  b_recovered (hex) =", hex(b_recovered))
print("  b_recovered bitlength =", b_recovered.bit_length())
print()


# --- Step 2: Compute shared_int = A ^ b (because generate_shared_secret used XOR) ---
shared_int = A ^ b_recovered
print("Step 2: Compute shared_int = A ^ b")
print("  A (hex) =", hex(A))
print("  shared_int (hex) =", hex(shared_int))
print("  shared_int bitlength =", shared_int.bit_length())
print()


# --- Step 3: Get m = flag2 by taking integer cube root of c -------------------
print("Step 3: Compute integer cube root of c (since m^3 == c if m^3 < n and no modular wrap)")
root, exact = integer_nth_root(c, 3)
print("  cube_root (floor) bitlength =", root.bit_length())
print("  exact cube? ->", exact)
if not exact:
    # If not exact, still check whether (root+1)**3 == c
    if pow(root+1, 3) == c:
        root = root+1
        exact = True
        print("  found exact with root+1")
if not exact:
    print("Warning: c is not a perfect cube. The script will attempt best-effort recovery (using floor(root)).")
print()


m = root  # this should be flag2 = FLAG_INT ^ shared_int
print("m (flag2) hex:", hex(m))
print("m bitlength:", m.bit_length())
print()


# --- Step 4: Recover flag_int = m ^ shared_int ------------------------------
flag_int = m ^ shared_int
flag_bytes = int_to_bytes(flag_int)
print("Step 4: Recover flag_int = m ^ shared_int")
print("  flag_int (hex):", hex(flag_int))
print("  flag_int byte-length:", len(flag_bytes))
print("  flag bytes (hex):", flag_bytes.hex())
print("  flag bytes (ascii/printable):", bytes_printable(flag_bytes))
print()


# If the result has a familiar wrapper like flag{...} or cry{...}, show it clearly
decoded = None
try:
    decoded = flag_bytes.decode('utf-8')
except:
    # not valid utf-8, but still show printable
    decoded = bytes_printable(flag_bytes)


print("Final recovered flag (best-effort):")
print(decoded)
print("\nDone.")
