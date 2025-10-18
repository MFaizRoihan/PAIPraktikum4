# hash_cracker.py
# Small demo dictionary cracker for given MD5 and SHA256 hashes

import hashlib

sha256_hash = "28cc09d8d8959871a97b24a07d87bcb05b9f3e7ac6d9f20ff82196ca5f908b2c"
md5_hash = "6c569aabbf7775ef8fc570e228c16b98"

wordlist = [
    "password","password!","123456","12345678","letmein","secret",
    "admin","qwerty","password1","1234567","123456789","iloveyou"
]

def try_find(h, algo="sha256"):
    for w in wordlist:
        hh = hashlib.sha256(w.encode()).hexdigest() if algo == "sha256" else hashlib.md5(w.encode()).hexdigest()
        if hh == h:
            return w
    return None

print("Trying small wordlist...")
md5_plain = try_find(md5_hash, "md5")
sha256_plain = try_find(sha256_hash, "sha256")

print("MD5 result:", md5_plain)
print("SHA256 result:", sha256_plain)

if sha256_plain is None:
    print("\nNote: SHA256 not found in small list. To continue, use a large wordlist + hashcat or run a larger python-based brute-force.")
    print("Example hashcat command (if you have GPU):")
    print("hashcat -m 1400 hashes.txt /path/to/wordlist.txt")
