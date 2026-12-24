import hashlib
import hmac

from simple_ctx_log import Logger, parse_signed_logs, recompute_hash_chain


def signed_output(capsys, messages, **options):
    logger = Logger(**options)
    for message in messages:
        logger.log(message)
    entries = parse_signed_logs(capsys.readouterr().out)
    return [msg for msg, _ in entries], [sig for _, sig in entries]


def test_log_signing_integrity(capsys):
    messages, hashes = signed_output(
        capsys, ["first message", "second message", "third message"], hash_chain=True
    )

    assert len(messages) == 3
    assert hashes == recompute_hash_chain(messages)


def test_log_signing_with_hmac_key(capsys):
    key = b"super-secret-key"
    messages, hashes = signed_output(capsys, ["alpha", "beta"], signing_key=key)

    assert len(messages) == 2
    assert hashes == recompute_hash_chain(messages, key=key)
    assert hashes != recompute_hash_chain(messages)
    first = hmac.new(key, bytes(32) + messages[0].encode(), hashlib.sha256)
    assert hashes[0] == first.hexdigest()


def test_log_signing_detects_message_tampering(capsys):
    messages, hashes = signed_output(capsys, ["original", "unchanged"], hash_chain=True)
    assert len(messages) == 2
    assert hashes == recompute_hash_chain(messages)

    messages[0] = messages[0].replace("original", "tampered")

    assert hashes != recompute_hash_chain(messages)


def test_log_signing_detects_missing_log(capsys):
    messages, hashes = signed_output(capsys, ["one", "two", "three"], hash_chain=True)
    assert len(messages) == 3
    assert hashes == recompute_hash_chain(messages)

    del messages[1]
    recomputed = recompute_hash_chain(messages)

    assert hashes[: len(recomputed)] != recomputed


def test_log_signing_detects_injected_log(capsys):
    messages, hashes = signed_output(capsys, ["first", "second"], hash_chain=True)
    assert len(messages) == 2
    assert hashes == recompute_hash_chain(messages)

    messages.insert(1, "FAKE LOG ENTRY")

    assert hashes != recompute_hash_chain(messages)
