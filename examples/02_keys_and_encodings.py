"""Where HMAC results go wrong: str versus bytes, hex versus raw, key length."""
import hashlib
import hmac

msg = b"what do ya want for nothing?"

# 1. HMAC takes bytes. A str raises TypeError.
try:
    hmac.new("Jefe", msg, hashlib.sha256)
except TypeError as e:
    print("str key:", e)

# 2. A hex string is not the bytes it spells.
hex_key = "6b6579"                      # the hex of b"key"
as_text = hmac.new(hex_key.encode(), msg, hashlib.sha256).hexdigest()
as_bytes = hmac.new(bytes.fromhex(hex_key), msg, hashlib.sha256).hexdigest()
print("hex key as text :", as_text[:16])
print("hex key as bytes:", as_bytes[:16])

# 3. A key longer than the block size (64 bytes for SHA-256) is hashed first,
#    so it equals the hash of that key used as the key.
long_key = b"k" * 100
a = hmac.new(long_key, msg, hashlib.sha256).digest()
b = hmac.new(hashlib.sha256(long_key).digest(), msg, hashlib.sha256).digest()
print("long key == hashed key:", a == b)

# 4. Trailing zero bytes in a short key do not change the tag.
c = hmac.new(b"Jefe", msg, hashlib.sha256).digest()
d = hmac.new(b"Jefe" + b"\x00" * 10, msg, hashlib.sha256).digest()
print("zero-padded key equal:", c == d)

# 5. Case and encoding of the output text are your own convention.
tag = hmac.new(b"Jefe", msg, hashlib.sha256)
print(tag.hexdigest() == tag.hexdigest().upper().lower())
