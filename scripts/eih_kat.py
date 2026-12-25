#!/usr/bin/env python3
"""Independent EIH (extended identity header) KAT generator for ss2022.

Implements the sing-shadowsocks2 client algorithm directly (not gg-ng's
code) so the Go unit test can be anchored to a non-circular vector:
  EIH_i = AES-ECB(identitySubkey_i).Encrypt(blake3(psk_{i+1})[:16])
  identitySubkey_i = blake3.derive_key("shadowsocks 2022 identity subkey",
                                       key_material = psk_i || salt,
                                       out_len = len(psk_i))
"""
import base64
import blake3
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PSK_A = base64.b64decode("DF7wjMJjbmchn4eOaN91og==")
PSK_B = base64.b64decode("XsiGbWUpxoxscBGuHhsz+A==")
SALT = bytes(range(16))


def eih(psk_i, psk_next, salt):
    mat = psk_i + salt
    sub = blake3.blake3(
        mat, derive_key_context="shadowsocks 2022 identity subkey"
    ).digest(length=len(psk_i))
    psh = blake3.blake3(psk_next).digest(64)[:16]
    ecb = Cipher(algorithms.AES(sub), modes.ECB()).encryptor()
    return ecb.update(psh) + ecb.finalize()


print("salt      =", SALT.hex())
print("eih(A;B)  =", eih(PSK_A, PSK_B, SALT).hex())
