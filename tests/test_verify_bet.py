import hashlib
import hmac
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import verify_bet as vb  # noqa: E402

S, C, N = "demo-server-seed", "demo-client-seed", 1


def test_commitment_is_sha256_of_seed():
    assert vb.commitment(S) == hashlib.sha256(S.encode()).hexdigest()


def test_tag_matches_plain_hmac():
    want = hmac.new(S.encode(), f"{C}:{N}".encode(), hashlib.sha256).hexdigest()
    assert vb.tag(S, C, N) == want


def test_roll_range_and_value():
    assert vb.roll("00000000" + "0" * 56) == 0.0
    assert vb.roll("ffffffff" + "0" * 56) == 99.99
    assert vb.roll("80000000" + "0" * 56) == 50.0


def test_verify_accepts_correct_bet():
    t = vb.tag(S, C, N)
    checks, _ = vb.verify(S, C, N, vb.commitment(S).upper(), vb.roll(t))
    assert checks == {"commitment": True, "roll": True}


def test_verify_rejects_wrong_seed_and_result():
    t = vb.tag(S, C, N)
    checks, _ = vb.verify("other-seed", C, N, vb.commitment(S), vb.roll(t))
    assert checks["commitment"] is False
    checks, _ = vb.verify(S, C, N + 1, None, vb.roll(t))
    assert checks["roll"] is False


def test_layout_changes_result():
    assert vb.tag(S, C, N) != vb.tag(S, C, N, "{client}-{nonce}")


def test_main_exit_codes(capsys):
    good = vb.commitment(S)
    assert vb.main(["--server-seed", S, "--client-seed", C, "--nonce", "1", "--commitment", good]) == 0
    assert vb.main(["--server-seed", S, "--client-seed", C, "--nonce", "1", "--commitment", "0" * 64]) == 1
    out = capsys.readouterr().out
    assert "MATCH" in out and "MISMATCH" in out
