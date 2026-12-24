import hashlib
import hmac

import pytest

MSG = b"what do ya want for nothing?"


def test_str_key_is_rejected():
    with pytest.raises(TypeError):
        hmac.new("Jefe", MSG, hashlib.sha256)


def test_hex_text_differs_from_hex_bytes():
    a = hmac.new(b"6b6579", MSG, hashlib.sha256).digest()
    b = hmac.new(bytes.fromhex("6b6579"), MSG, hashlib.sha256).digest()
    assert a != b


def test_long_key_equals_its_hash():
    k = b"k" * 100
    assert hmac.digest(k, MSG, "sha256") == hmac.digest(hashlib.sha256(k).digest(), MSG, "sha256")


def test_zero_padding_short_key_is_invisible():
    assert hmac.digest(b"Jefe", MSG, "sha256") == hmac.digest(b"Jefe" + b"\0" * 10, MSG, "sha256")


def test_chunked_update_equals_one_shot():
    h = hmac.new(b"Jefe", digestmod=hashlib.sha256)
    h.update(MSG[:5])
    h.update(MSG[5:])
    assert h.digest() == hmac.digest(b"Jefe", MSG, "sha256")


def test_compare_digest():
    t = hmac.digest(b"Jefe", MSG, "sha256")
    assert hmac.compare_digest(t, bytes(t))
    assert not hmac.compare_digest(t, bytes(32))
    with pytest.raises(TypeError):
        hmac.compare_digest("é", "é")
    with pytest.raises(TypeError):
        hmac.compare_digest("ab", b"ab")
