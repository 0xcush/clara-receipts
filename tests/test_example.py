"""The committed example in examples/budget-lp verifies, and a one-byte change to any file it binds fails.

This is the check a reader runs from the README, kept honest by the suite.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from helpers import RECEIPTS

from clara_receipts_verify.check import verify

EX = RECEIPTS / "examples" / "budget-lp"
ARTEFACTS = {
    "question": "question.txt",
    "answer": "answer.txt",
    "weights": "model-weights-placeholder.txt",
    "core[0].input": "core-input.json",
    "core[0].output": "core-output.json",
    "core[0].certificate": "core-certificate.json",
}


def _run(files: dict[str, bytes], manifest: bytes | None = None, envelope: bytes | None = None) -> dict:
    return verify(
        envelope if envelope is not None else (EX / "receipt.json").read_bytes(),
        (RECEIPTS / "examples" / "example-pubkey.pem").read_bytes(),
        manifest_bytes=manifest if manifest is not None else (EX / "manifest.json").read_bytes(),
        artefacts=files,
        require_artefacts=True,
    )


def _files() -> dict[str, bytes]:
    return {name: (EX / path).read_bytes() for name, path in ARTEFACTS.items()}


def test_example_verifies():
    verdict = _run(_files())
    failed = [c["check"] for c in verdict["checks"] if not c["ok"]]
    assert verdict["ok"] and not failed, failed


@pytest.mark.parametrize("name", sorted(ARTEFACTS))
def test_one_byte_change_to_an_artefact_fails(name):
    files = _files()
    data = bytearray(files[name])
    data[len(data) // 2] ^= 0x01
    files[name] = bytes(data)
    verdict = _run(files)
    assert not verdict["ok"]
    assert any(not c["ok"] and c["check"] == f"artefact:{name}" for c in verdict["checks"])


def test_one_byte_change_to_the_envelope_fails():
    env = bytearray((EX / "receipt.json").read_bytes())
    i = env.index(b'"sig":"') + len(b'"sig":"') + 4
    env[i] = ord("A") if env[i] != ord("A") else ord("B")
    assert not _run(_files(), envelope=bytes(env))["ok"]
