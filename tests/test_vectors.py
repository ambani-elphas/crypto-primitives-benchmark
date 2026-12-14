"""Known-answer tests: the primitives being timed must produce the published outputs,
and both libraries must agree with each other byte for byte."""
import hashlib
import os

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from Crypto.Cipher import AES as PC_AES, ChaCha20_Poly1305 as PC_CC
from Crypto.Hash import SHA256 as PC_SHA256, SHA3_256 as PC_SHA3

# FIPS 180-4 / FIPS 202 examples for the message "abc"
HASH_VECTORS = {
    "SHA-256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "SHA3-256": "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
}

# McGrew & Viega, "The Galois/Counter Mode of Operation", test cases 1 and 2 (AES-128, zero key and IV)
GCM_VECTORS = [
    (b"", "", "58e2fccefa7e3061367f1d57a4e7455a"),
    (bytes(16), "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"),
]


def _digest_cryptography(name, data):
    h = hashes.Hash(hashes.SHA256() if name == "SHA-256" else hashes.SHA3_256())
    h.update(data)
    return h.finalize()


def _digest_pycryptodome(name, data):
    return (PC_SHA256 if name == "SHA-256" else PC_SHA3).new(data).digest()


@pytest.mark.parametrize("name", sorted(HASH_VECTORS))
def test_hash_known_answer(name):
    expected = bytes.fromhex(HASH_VECTORS[name])
    assert _digest_cryptography(name, b"abc") == expected
    assert _digest_pycryptodome(name, b"abc") == expected


@pytest.mark.parametrize("name", sorted(HASH_VECTORS))
@pytest.mark.parametrize("size", [0, 1, 64, 1 << 16])
def test_hash_libraries_match_hashlib(name, size):
    data = os.urandom(size)
    ref = (hashlib.sha256 if name == "SHA-256" else hashlib.sha3_256)(data).digest()
    assert _digest_cryptography(name, data) == ref
    assert _digest_pycryptodome(name, data) == ref


@pytest.mark.parametrize("plaintext,ct_hex,tag_hex", GCM_VECTORS)
def test_aes_gcm_known_answer(plaintext, ct_hex, tag_hex):
    key, nonce = bytes(16), bytes(12)
    out = AESGCM(key).encrypt(nonce, plaintext, None)
    assert out == bytes.fromhex(ct_hex + tag_hex)
    ct, tag = PC_AES.new(key, PC_AES.MODE_GCM, nonce=nonce).encrypt_and_digest(plaintext)
    assert ct + tag == out


@pytest.mark.parametrize("keylen", [16, 32])
def test_aes_gcm_libraries_agree(keylen):
    key, nonce, data = os.urandom(keylen), os.urandom(12), os.urandom(4096)
    ct, tag = PC_AES.new(key, PC_AES.MODE_GCM, nonce=nonce).encrypt_and_digest(data)
    assert AESGCM(key).encrypt(nonce, data, None) == ct + tag


def test_chacha20_poly1305_libraries_agree():
    key, nonce, data = os.urandom(32), os.urandom(12), os.urandom(4096)
    ct, tag = PC_CC.new(key=key, nonce=nonce).encrypt_and_digest(data)
    assert ChaCha20Poly1305(key).encrypt(nonce, data, None) == ct + tag


@pytest.mark.parametrize("cls,keylen", [(AESGCM, 16), (AESGCM, 32), (ChaCha20Poly1305, 32)])
def test_aead_rejects_tampered_ciphertext(cls, keylen):
    from cryptography.exceptions import InvalidTag
    aead, nonce = cls(os.urandom(keylen)), os.urandom(12)
    ct = bytearray(aead.encrypt(nonce, b"attack at dawn", None))
    ct[0] ^= 1
    with pytest.raises(InvalidTag):
        aead.decrypt(nonce, bytes(ct), None)
