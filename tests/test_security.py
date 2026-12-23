from app.security import hash_password, new_session_token, token_digest, verify_password


def test_password_hash_is_salted_and_verifiable():
    password = "correct horse battery staple"
    first = hash_password(password)
    second = hash_password(password)

    assert first != second
    assert verify_password(password, first)
    assert not verify_password("wrong password", first)
    assert not verify_password(password, "invalid-hash")


def test_session_token_is_random_and_only_digest_is_stored():
    first, second = new_session_token(), new_session_token()

    assert first != second
    assert len(token_digest(first)) == 64
    assert token_digest(first) != first
