# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
ECDSA adaptor signatures matching the Discreet Log Contracts specification and
`secp256k1-zkp` (`src/modules/ecdsa_adaptor`), byte for byte.

Unlike `ecdsaotves`, the DLEQ proof challenge hashes the encryption public key
`Y = y*G` alongside `(R', R, R1, R2)`, so the construction is sound both when
the verifier chooses `Y` and when the signer chooses `Y` (maker-locks-first
script-coin offers).

Wire format (162 bytes):
- `0..33`   `R`   (`k*Y`, 33-byte compressed point)
- `33..66`  `R'`  (`k*G`, 33-byte compressed point)
- `66..98`  `s'`  (`k^-1 * (m + R.x * x) mod n`, 32-byte big-endian scalar)
- `98..130` `e`   (`H_DLEQ(R' || Y || R || j*G || j*Y) mod n`, 32 bytes)
- `130..162` `s`  (`j + e*k mod n`, 32 bytes)
"""

import hashlib

from coincurve import PublicKey

ADAPTOR_SIG_LEN = 162
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N >> 1


class AdaptorSigError(ValueError):
    """Invalid key, point, DER signature, or adaptor proof."""


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _tagged_hash(tag: bytes, data: bytes) -> bytes:
    t = _sha256(tag)
    return _sha256(t + t + data)


def _nonce(
    tag: bytes,
    key32: bytes,
    pk33: bytes,
    msg32: bytes,
    aux32: bytes | None = None,
) -> bytes:
    if aux32 is not None:
        aux32 = bytes(aux32)
        if len(aux32) != 32:
            raise AdaptorSigError("Auxiliary randomness must be 32 bytes")
        mask = _tagged_hash(b"ECDSAadaptor/aux", aux32)
        key32 = bytes(a ^ b for a, b in zip(key32, mask))
    return _tagged_hash(tag, key32 + pk33 + msg32)


def _dleq_challenge(
    p1_33: bytes, y_33: bytes, p2_33: bytes, r1_33: bytes, r2_33: bytes
) -> int:
    return (
        int.from_bytes(
            _tagged_hash(b"DLEQ", p1_33 + y_33 + p2_33 + r1_33 + r2_33), "big"
        )
        % SECP256K1_N
    )


def _parse_point(pk33: bytes) -> PublicKey:
    pk33 = bytes(pk33)
    if len(pk33) != 33 or pk33[0] not in (2, 3):
        raise AdaptorSigError("Expected 33-byte compressed secp256k1 point")
    try:
        return PublicKey(pk33)
    except Exception as e:
        raise AdaptorSigError("Invalid secp256k1 point") from e


def _parse_seckey(key32: bytes) -> int:
    key32 = bytes(key32)
    if len(key32) != 32:
        raise AdaptorSigError("Expected 32-byte scalar")
    v = int.from_bytes(key32, "big")
    if v <= 0 or v >= SECP256K1_N:
        raise AdaptorSigError("Scalar out of range")
    return v


def _nonzero_reduced(raw32: bytes) -> int:
    v = int.from_bytes(raw32, "big") % SECP256K1_N
    if v == 0:
        raise AdaptorSigError("Degenerate zero scalar")
    return v


def _mul_base(scalar: int) -> PublicKey:
    return PublicKey.from_secret(scalar.to_bytes(32, "big"))


def _mul_point(point: PublicKey, scalar: int) -> PublicKey:
    return PublicKey(point.format()).multiply(scalar.to_bytes(32, "big"))


def _negate_point(point: PublicKey) -> PublicKey:
    raw = point.format()
    return PublicKey(bytes((raw[0] ^ 1,)) + raw[1:])


def _lincomb(a_point: PublicKey | None, b_point: PublicKey | None) -> PublicKey:
    if a_point is None and b_point is None:
        raise AdaptorSigError("Point at infinity")
    if a_point is None:
        return b_point
    if b_point is None:
        return a_point
    try:
        return PublicKey.combine_keys([a_point, b_point])
    except Exception as e:
        raise AdaptorSigError("Point at infinity") from e


def _parse_adaptor_sig(sig: bytes) -> tuple:
    sig = bytes(sig)
    if len(sig) != ADAPTOR_SIG_LEN:
        raise AdaptorSigError(
            f"Adaptor signature must be {ADAPTOR_SIG_LEN} bytes, got {len(sig)}"
        )
    r_pt = _parse_point(sig[0:33])
    sigr = int.from_bytes(sig[1:33], "big") % SECP256K1_N
    if sigr == 0:
        raise AdaptorSigError("Zero signature r")
    rp_pt = _parse_point(sig[33:66])
    sp = _parse_seckey(sig[66:98])
    e = int.from_bytes(sig[98:130], "big") % SECP256K1_N
    s = int.from_bytes(sig[130:162], "big")
    if s >= SECP256K1_N:
        raise AdaptorSigError("DLEQ s out of range")
    return r_pt, rp_pt, sigr, sp, e, s


def well_formed(sig: bytes) -> bool:
    try:
        _parse_adaptor_sig(sig)
        return True
    except AdaptorSigError:
        return False


def encrypt(
    sign_key: bytes,
    encrypt_pubkey: bytes,
    msg: bytes,
    aux: bytes | None = None,
) -> bytes:
    """Create a 162-byte adaptor signature on 32-byte `msg` encrypted to `encrypt_pubkey`."""
    sign_key = bytes(sign_key)
    encrypt_pubkey = bytes(encrypt_pubkey)
    msg = bytes(msg)
    if len(msg) != 32:
        raise AdaptorSigError("Message digest must be 32 bytes")
    y_pt = _parse_point(encrypt_pubkey)
    x = _parse_seckey(sign_key)
    k = _nonzero_reduced(
        _nonce(b"ECDSAadaptor/non", sign_key, encrypt_pubkey, msg, aux)
    )

    r_pt = _mul_point(y_pt, k)
    rp_pt = _mul_base(k)
    r33 = r_pt.format()
    rp33 = rp_pt.format()

    statement = _sha256(rp33 + r33)
    j = _nonzero_reduced(
        _nonce(b"DLEQ", k.to_bytes(32, "big"), encrypt_pubkey, statement, aux)
    )
    r1_33 = _mul_base(j).format()
    r2_33 = _mul_point(y_pt, j).format()
    e = _dleq_challenge(rp33, encrypt_pubkey, r33, r1_33, r2_33)
    s = (j + e * k) % SECP256K1_N

    sigr = int.from_bytes(r33[1:33], "big") % SECP256K1_N
    m = int.from_bytes(msg, "big") % SECP256K1_N
    sp = (pow(k, -1, SECP256K1_N) * (m + sigr * x)) % SECP256K1_N
    if sigr == 0 or sp == 0:
        raise AdaptorSigError("Degenerate adaptor signature")

    return (
        r33
        + rp33
        + sp.to_bytes(32, "big")
        + e.to_bytes(32, "big")
        + s.to_bytes(32, "big")
    )


def verify(sig: bytes, sign_pubkey: bytes, msg: bytes, encrypt_pubkey: bytes) -> bool:
    """Return True if `sig` is `sign_pubkey`'s valid adaptor signature on `msg` under `encrypt_pubkey`."""
    try:
        sig = bytes(sig)
        sign_pubkey = bytes(sign_pubkey)
        msg = bytes(msg)
        encrypt_pubkey = bytes(encrypt_pubkey)
        if len(msg) != 32:
            return False
        r_pt, rp_pt, sigr, sp, e, s = _parse_adaptor_sig(sig)
        y_pt = _parse_point(encrypt_pubkey)
        x_pt = _parse_point(sign_pubkey)

        # DLEQ check: R1 = s*G - e*R', R2 = s*Y - e*R
        s_g = _mul_base(s) if s != 0 else None
        neg_e_rp = _negate_point(_mul_point(rp_pt, e)) if e != 0 else None
        r1_33 = _lincomb(s_g, neg_e_rp).format()

        s_y = _mul_point(y_pt, s) if s != 0 else None
        neg_e_r = _negate_point(_mul_point(r_pt, e)) if e != 0 else None
        r2_33 = _lincomb(s_y, neg_e_r).format()

        rp33 = sig[33:66]
        r33 = sig[0:33]
        if _dleq_challenge(rp33, encrypt_pubkey, r33, r1_33, r2_33) != e:
            return False

        # Pre-signature check: R' == sp^-1 * (m*G + sigr*X)
        m = int.from_bytes(msg, "big") % SECP256K1_N
        m_g = _mul_base(m) if m != 0 else None
        sigr_x = _mul_point(x_pt, sigr)
        rhs = _mul_point(_lincomb(m_g, sigr_x), pow(sp, -1, SECP256K1_N))
        return rhs.format() == rp33
    except AdaptorSigError:
        return False


def decrypt(decrypt_key: bytes, sig: bytes) -> tuple[bytes, bytes]:
    """Adapt `sig` using 32-byte `decrypt_key` `y`, returning `(r32, low_s32)`."""
    sig = bytes(sig)
    if len(sig) != ADAPTOR_SIG_LEN:
        raise AdaptorSigError(
            f"Adaptor signature must be {ADAPTOR_SIG_LEN} bytes, got {len(sig)}"
        )
    y = _parse_seckey(decrypt_key)
    sigr = int.from_bytes(sig[1:33], "big") % SECP256K1_N
    if sigr == 0:
        raise AdaptorSigError("Zero signature r")
    sp = _parse_seckey(sig[66:98])
    s = (sp * pow(y, -1, SECP256K1_N)) % SECP256K1_N
    if s == 0:
        raise AdaptorSigError("Zero decrypted s")
    if s > SECP256K1_HALF_N:
        s = SECP256K1_N - s
    return sigr.to_bytes(32, "big"), s.to_bytes(32, "big")


def encode_der(r32: bytes, s32: bytes) -> bytes:
    """Canonical BIP-66 DER encoding of `(r32, s32)` (without sighash byte)."""
    r_int = _parse_seckey(r32)
    s_int = _parse_seckey(s32)

    def _der_int(v: int) -> bytes:
        b = v.to_bytes((v.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes((len(b),)) + b

    body = _der_int(r_int) + _der_int(s_int)
    return b"\x30" + bytes((len(body),)) + body


def parse_der(der: bytes) -> tuple[bytes, bytes]:
    """Strict BIP-66 DER parser returning `(r32, s32)` (caller strips any sighash byte)."""
    der = bytes(der)
    if len(der) < 8 or len(der) > 72 or der[0] != 0x30 or der[1] != len(der) - 2:
        raise AdaptorSigError("Invalid DER signature envelope")
    idx = 2
    parts = []
    for _ in range(2):
        if idx + 2 > len(der) or der[idx] != 0x02:
            raise AdaptorSigError("Invalid DER integer tag")
        length = der[idx + 1]
        idx += 2
        if length == 0 or idx + length > len(der):
            raise AdaptorSigError("Invalid DER integer length")
        raw = der[idx : idx + length]
        idx += length
        if raw[0] & 0x80:
            raise AdaptorSigError("Negative DER integer")
        if len(raw) > 1 and raw[0] == 0x00 and not (raw[1] & 0x80):
            raise AdaptorSigError("Non-minimal DER integer padding")
        val = int.from_bytes(raw, "big")
        if val <= 0 or val >= SECP256K1_N:
            raise AdaptorSigError("DER scalar out of secp256k1 range")
        parts.append(val.to_bytes(32, "big"))
    if idx != len(der):
        raise AdaptorSigError("Trailing bytes in DER signature")
    return parts[0], parts[1]


def decrypt_der(decrypt_key: bytes, sig: bytes) -> bytes:
    """Adapt `sig` using `decrypt_key` `y` and return canonical low-S DER bytes."""
    r32, s32 = decrypt(decrypt_key, sig)
    return encode_der(r32, s32)


def recover(sig_r: bytes, sig_s: bytes, sig: bytes, encrypt_pubkey: bytes) -> bytes:
    """Recover the exact 32-byte secret `y` matching `encrypt_pubkey = y*G`."""
    sig = bytes(sig)
    encrypt_pubkey = bytes(encrypt_pubkey)
    if len(sig) != ADAPTOR_SIG_LEN:
        raise AdaptorSigError(
            f"Adaptor signature must be {ADAPTOR_SIG_LEN} bytes, got {len(sig)}"
        )
    _parse_point(encrypt_pubkey)
    adaptor_r = int.from_bytes(sig[1:33], "big") % SECP256K1_N
    sp = _parse_seckey(sig[66:98])
    r = _parse_seckey(sig_r)
    s = _parse_seckey(sig_s)
    if r != adaptor_r:
        raise AdaptorSigError("Signature r does not match adaptor signature")
    y = (pow(s, -1, SECP256K1_N) * sp) % SECP256K1_N
    if y == 0:
        raise AdaptorSigError("Zero recovered scalar")
    implied = _mul_base(y).format()
    if implied[1:] != encrypt_pubkey[1:]:
        raise AdaptorSigError("Recovered scalar does not match encryption pubkey")
    # Low-S normalization (or witness malleation) negates s and therefore y;
    # check compressed y-parity so LazLock._pointAddress(y) always matches t.secret.
    if implied[0] != encrypt_pubkey[0]:
        y = SECP256K1_N - y
    return y.to_bytes(32, "big")


def recover_der(der: bytes, sig: bytes, encrypt_pubkey: bytes) -> bytes:
    """Recover the exact 32-byte secret `y` from a DER signature (without sighash byte)."""
    r32, s32 = parse_der(der)
    return recover(r32, s32, sig, encrypt_pubkey)
