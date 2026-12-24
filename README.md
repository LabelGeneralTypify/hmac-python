# HMAC Python

HMAC in Python is `hmac.new(key, msg, hashlib.sha256).hexdigest()` from the standard library, with `key` and `msg` as bytes. This repository collects short, runnable examples of the `hmac` module, a pytest suite built on RFC 4231 vectors, and `verify_bet.py`, a single file that checks a commitment and a result from a server seed, a client seed and a nonce.

![HMAC Python: two byte grids and a tag bar compared against a copy inside nested frames](assets/banner.webp)

Python 3.8 or newer, nothing to install except `pytest` for the tests.

```bash
python3 examples/01_basic.py
python3 verify_bet.py --server-seed demo-server-seed --client-seed demo-client-seed --nonce 1
pip install pytest && pytest -q        # 20 passed
```

| Path | What it shows |
|---|---|
| `examples/01_basic.py` | `hmac.new`, `hmac.digest`, chunked `update`, digest sizes |
| `examples/02_keys_and_encodings.py` | str versus bytes, hex text versus hex bytes, long keys, zero padding |
| `examples/03_compare_digest.py` | `hmac.compare_digest` and the errors it raises |
| `examples/04_sign_and_verify.py` | sign a payload and check it, the webhook pattern |
| `verify_bet.py` | commitment and result check from the seeds, with a CLI |
| `tests/` | RFC 4231 cases 1, 2 and 6, encoding pitfalls, `verify_bet` behaviour |

## Basic usage

```python
import hashlib
import hmac

tag = hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).hexdigest()
# 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843
```

`digestmod` is required since Python 3.8 and can be a constructor such as `hashlib.sha256` or its name as a string. For one message, `hmac.digest(key, msg, "sha256")` returns the raw bytes and skips the object. To feed data in pieces, create the object without a message and call `update`:

```python
h = hmac.new(b"secret-key", digestmod=hashlib.sha256)
h.update(b"hel")
h.update(b"lo")
h.hexdigest()   # same as hmac.digest(b"secret-key", b"hello", "sha256").hex()
```

Digest sizes are 20, 32, 48 and 64 bytes for SHA-1, SHA-256, SHA-384 and SHA-512. SHA-256 is the usual choice. The construction itself is defined in [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104); how it is built is in the [`hmac` repository](https://github.com/LabelGeneralTypify/hmac).

## Keys and encodings

Most wrong HMAC values in Python come from the bytes you pass in, not from the algorithm. `examples/02_keys_and_encodings.py` prints each case.

| Mistake | What happens | Fix |
|---|---|---|
| Passing a `str` key | `TypeError: key: expected bytes or bytearray` | `key.encode("utf-8")` |
| Hex text used as the key | a different tag than the bytes it spells | `bytes.fromhex(hex_key)` when the other side uses raw bytes |
| Key longer than the block (64 bytes for SHA-256) | hashed first, so it equals using its own digest as the key | nothing to fix; it is reduced to 32 bytes either way |
| Zero bytes appended to a short key | same tag | do not rely on it to tell keys apart |
| Comparing hex in different case | `"AB" != "ab"` | lower-case both sides or compare raw bytes |

Agree on one encoding with the other side, usually UTF-8 for text and raw bytes for hex or base64 data.

## compare_digest

Check a received tag with `hmac.compare_digest`, which takes the same time wherever two values start to differ, so the comparison itself leaks nothing about how many leading bytes matched. The [Python documentation](https://docs.python.org/3/library/hmac.html) recommends it over `==` for this reason.

```python
expected = hmac.new(key, body, hashlib.sha256).hexdigest()
ok = hmac.compare_digest(expected, received)
```

Both arguments must be the same type. Two `str` values must be ASCII only, otherwise `TypeError`; use `.encode()` on both for anything else. A `str` against `bytes` also raises.

## Verify a bet

`verify_bet.py` is a standard-library script that checks a settled bet in a commit-then-reveal game. The server publishes `SHA-256(server_seed)` before the bet, you set a client seed, and after the seed is revealed you recompute everything. The layout in the script:

```text
commitment = SHA-256(server_seed)
tag        = HMAC-SHA256(key = server_seed, message = "client_seed:nonce")
roll       = first 4 bytes of the tag as a big-endian integer / 2**32, as 0.00 to 99.99
```

```bash
python3 verify_bet.py --server-seed demo-server-seed --client-seed demo-client-seed --nonce 1 \
    --commitment 66eee71c64df159e2676b96e4fb069ba27a2915c095218d041c38950fd2882ce --roll 68.45
```

```text
commitment : 66eee71c64df159e2676b96e4fb069ba27a2915c095218d041c38950fd2882ce
hmac-sha256: af3d71a5ec599e4efe22d2c7a0f97f60ac89d34a56af81b0c7c48efe0e21c053
roll       : 68.45
commitment : MATCH
roll       : MATCH
```

Exit code 0 means every check you supplied matched, 1 means one failed. A real site may order the inputs differently, add a cursor, or read the bytes another way. The message template is a parameter (`--layout "{client}:{nonce}"`), and the roll rule is one short function, `roll()`. Without the operator's published formula a match proves nothing. Even with one, a matching hash shows only that the inputs were not changed after the commitment; it says nothing about the odds of the game. 

The same HMAC-SHA256 step with a browser demo is in [HMAC-SHA256 explained](https://labelgeneraltypify.github.io/provably-fair-guide/hmac-sha256/?utm_source=github&utm_medium=readme&utm_campaign=LabelGeneralTypify), and the Python side of provably fair checks is covered in the [HMAC Python guide](https://labelgeneraltypify.github.io/provably-fair-guide/hmac-python/?utm_source=github&utm_medium=readme&utm_campaign=LabelGeneralTypify).

Gambling is for adults, 18+. Play only with money you can afford to lose.

## Tests

`tests/test_rfc4231.py` runs HMAC-SHA-256 on test cases 1, 2 and 6 of [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) through both `hmac.new` and `hmac.digest`.

| Case | Key | Data | HMAC-SHA-256 |
|---|---|---|---|
| 1 | 20 bytes of `0x0b` | `Hi There` | `b0344c61...2e32cff7` |
| 2 | `Jefe` | `what do ya want for nothing?` | `5bdcc146...64ec3843` |
| 6 | 131 bytes of `0xaa` | `Test Using Larger Than Block-Size Key - Hash Key First` | `60e43159...0ee37f54` |

Case 6 is the one that exercises a key longer than the block size. `test_encodings.py` pins each row of the pitfalls table, and `test_verify_bet.py` covers the commitment, the tag, the roll boundaries (0.0, 50.0, 99.99), wrong seeds and the exit codes. All 20 tests pass.

## FAQ

**How do I compute HMAC-SHA256 in Python?**
`hmac.new(key_bytes, message_bytes, hashlib.sha256).hexdigest()`. Encode strings first.

**Why is my HMAC different from another language's?**
Check the key and message bytes first: hex text versus raw bytes, UTF-8 versus another encoding, a trailing newline, or a different message layout. The algorithm is the same everywhere.

**Is `==` safe for comparing HMAC values?**
Use `hmac.compare_digest` for tags that come from outside. It is just as short and avoids timing differences.

**Can verify_bet.py check any casino?**
No. It implements one example layout. Use it as a template once a site publishes its exact formula.

**Does a matching result mean the game is fair?**
It means the revealed seed produces the result shown. The house edge and the payout table are separate things to read.

## License

MIT for the code, see `LICENSE`. The test vectors are from RFC 4231, reproduced for testing.

Updated 25 December 2026.
