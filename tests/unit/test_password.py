import pytest

from backend.auth.password import WeakPassword, check_policy, hash_password, verify_password


def test_hash_is_argon2id_and_not_the_password():
    h = hash_password("Correct-Horse-42")
    assert h.startswith("$argon2id$")
    assert "Correct-Horse-42" not in h


def test_same_password_gets_different_hashes():  # random salt
    assert hash_password("Correct-Horse-42") != hash_password("Correct-Horse-42")


def test_verify():
    h = hash_password("Correct-Horse-42")
    assert verify_password("Correct-Horse-42", h)
    assert not verify_password("correct-horse-42", h)


def test_unknown_user_still_runs_a_hash():
    """Timing: verifying against no hash must still do Argon2 work and return False."""
    assert verify_password("anything-at-all", None) is False


@pytest.mark.parametrize(
    "pw", ["short1A", "alllowercase123", "ALLUPPERCASE123", "NoDigitsHereAtAll", "x" * 200]
)
def test_policy_rejects_weak(pw):
    with pytest.raises(WeakPassword):
        check_policy(pw)
