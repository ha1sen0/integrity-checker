import hashlib

from integrity_checker.hasher import calculate_hash

ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_known_hash(tmp_path):
    file_path = tmp_path / "abc.txt"
    file_path.write_bytes(b"abc")

    assert calculate_hash(file_path) == ABC_SHA256


def test_empty_file(tmp_path):
    file_path = tmp_path / "empty.bin"
    file_path.write_bytes(b"")

    assert calculate_hash(file_path) == hashlib.sha256(b"").hexdigest()


def test_file_larger_than_one_chunk(tmp_path):
    payload = bytes(range(256)) * 1024
    file_path = tmp_path / "large.bin"
    file_path.write_bytes(payload)

    assert calculate_hash(file_path) == hashlib.sha256(payload).hexdigest()


def test_missing_file_returns_none(tmp_path, capsys):
    assert calculate_hash(tmp_path / "missing.txt") is None
    assert "Error hashing" in capsys.readouterr().out


def test_unknown_algorithm_returns_none(tmp_path, capsys):
    file_path = tmp_path / "abc.txt"
    file_path.write_bytes(b"abc")

    assert calculate_hash(file_path, algorithm="not-a-real-algorithm") is None
    assert "Error hashing" in capsys.readouterr().out
