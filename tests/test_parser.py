
import pytest
from src.parser import is_valid_timestamp, parse_file


def test_valid_timestamp():
    assert is_valid_timestamp("2024-01-15 10:23:45") is True


def test_invalid_timestamp():
    assert is_valid_timestamp("2024-01-15 25:99:99") is False


def test_parse_valid_file(tmp_path):
    file = tmp_path / "valid.csv"

    file.write_text(
        "timestamp,event_type,username,source_ip,message\n"
        "2024-01-15 10:23:45,LOGIN_FAIL,alice,192.168.1.10,bad password\n",
        encoding="utf-8"
    )

    valid, bad = parse_file(file)

    assert len(valid) == 1
    assert len(bad) == 0


def test_parse_malformed_file(tmp_path):
    file = tmp_path / "bad.csv"

    file.write_text(
        "timestamp,event_type,username,source_ip,message\n"
        "2024-01-15 10:23:45,LOGIN_FAIL,alice\n",
        encoding="utf-8"
    )

    valid, bad = parse_file(file)

    assert len(valid) == 0
    assert len(bad) == 1


def test_missing_file():
    valid, bad = parse_file("missing_file.csv")

    assert len(valid) == 0
    assert len(bad) == 1
