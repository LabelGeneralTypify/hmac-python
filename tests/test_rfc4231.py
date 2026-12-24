"""HMAC-SHA-256 against RFC 4231 test cases 1, 2 and 6."""
import hashlib
import hmac

import pytest

CASES = {
    1: (bytes.fromhex("0b" * 20), b"Hi There",
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    2: (b"Jefe", b"what do ya want for nothing?",
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    6: (bytes.fromhex("aa" * 131),
        b"Test Using Larger Than Block-Size Key - Hash Key First",
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
}


@pytest.mark.parametrize("case", CASES)
def test_hmac_new(case):
    key, data, want = CASES[case]
    assert hmac.new(key, data, hashlib.sha256).hexdigest() == want


@pytest.mark.parametrize("case", CASES)
def test_hmac_digest_one_shot(case):
    key, data, want = CASES[case]
    assert hmac.digest(key, data, "sha256").hex() == want


def test_case_6_key_is_longer_than_block():
    key = CASES[6][0]
    assert len(key) == 131 > hashlib.sha256().block_size
