"""The shortest useful HMAC: hmac.new, hmac.digest and the hash choice."""
import hashlib
import hmac

key = b"secret-key"
msg = b"hello"

# one-shot, fastest for a single message
print(hmac.digest(key, msg, "sha256").hex())

# object form, lets you feed data in pieces
h = hmac.new(key, digestmod=hashlib.sha256)
h.update(b"hel")
h.update(b"lo")
print(h.hexdigest())

# same tag, two routes
assert h.digest() == hmac.digest(key, msg, "sha256")

# digest sizes in bytes
for name in ("sha1", "sha256", "sha384", "sha512"):
    print(name, hmac.new(key, msg, name).digest_size)
