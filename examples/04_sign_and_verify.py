"""Sign a message and verify it: the pattern behind webhooks and signed cookies."""
import hashlib
import hmac

SECRET = b"demo-shared-secret"


def sign(body: bytes) -> str:
    return hmac.new(SECRET, body, hashlib.sha256).hexdigest()


def check(body: bytes, signature: str) -> bool:
    return hmac.compare_digest(sign(body), signature)


body = b'{"order": 41, "amount": 1500}'
sig = sign(body)
print(sig)
print(check(body, sig))
print(check(b'{"order": 41, "amount": 9500}', sig))
