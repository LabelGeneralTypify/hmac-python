"""Compare tags with hmac.compare_digest, not ==."""
import hashlib
import hmac

key = b"Jefe"
msg = b"what do ya want for nothing?"
expected = hmac.new(key, msg, hashlib.sha256).hexdigest()

received = expected  # pretend this arrived from a client

print(hmac.compare_digest(expected, received))                 # True

# str arguments must be ASCII only
try:
    hmac.compare_digest("é", "é")
except TypeError as e:
    print("non-ascii str:", e)

# bytes work for any content
print(hmac.compare_digest("é".encode(), "é".encode()))         # True

# mixed types are rejected
try:
    hmac.compare_digest(expected, expected.encode())
except TypeError as e:
    print("mixed:", e)
