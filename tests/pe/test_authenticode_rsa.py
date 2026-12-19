import lief
import pytest

from utils import get_sample, parse_pe

FLAGS = lief.PE.Signature.VERIFICATION_FLAGS
SKIP_CERT_TIME = lief.PE.Signature.VERIFICATION_CHECKS.SKIP_CERT_TIME


def _rsa_public_operation(signer: lief.PE.SignerInfo) -> bytes:
    certificate = signer.cert
    assert certificate is not None

    rsa = certificate.rsa_info
    assert rsa is not None

    key_size = (rsa.key_size + 7) // 8
    decrypted = pow(
        int.from_bytes(signer.encrypted_digest, "big"),
        int.from_bytes(rsa.E, "big"),
        int.from_bytes(rsa.N, "big"),
    )
    return decrypted.to_bytes(key_size, "big")


@pytest.mark.thread_unsafe
def test_rsa_signature_with_raw_digest(capsys):
    signature = lief.PE.Signature.parse(get_sample("pkcs7/cert10.p7b"))
    assert signature is not None

    counter_signature = signature.signers[0].get_unauth_attribute(
        lief.PE.Attribute.TYPE.PKCS9_COUNTER_SIGNATURE
    )
    assert isinstance(counter_signature, lief.PE.PKCS9CounterSignature)

    encoded_message = _rsa_public_operation(counter_signature.signer)
    separator = encoded_message.index(0, 2)

    assert encoded_message[:2] == b"\x00\x01"
    assert encoded_message[2:separator] == b"\xff" * (separator - 2)
    assert separator >= 10
    assert len(encoded_message[separator + 1 :]) == 20

    capsys.readouterr()
    with lief.logging.level_scope(lief.logging.Level.Warn):
        assert signature.check(SKIP_CERT_TIME) == FLAGS.OK
    assert capsys.readouterr().err == ""


@pytest.mark.private
def test_rsa_signature_with_data_after_the_digest():
    signature = lief.PE.Signature.parse(
        get_sample("private/pkcs7/authenticode_rsa_trailing_data.p7b")
    )
    assert signature is not None

    encoded_message = _rsa_public_operation(signature.signers[0])
    assert encoded_message[:11] == b"\x00\x01" + b"\xff" * 8 + b"\x00"
    digest_info_offset = 11
    assert encoded_message[digest_info_offset] == 0x30
    assert encoded_message[digest_info_offset + 1] < 0x80
    digest_info_end = digest_info_offset + 2 + encoded_message[digest_info_offset + 1]
    assert digest_info_end < len(encoded_message)
    assert signature.check(SKIP_CERT_TIME) == FLAGS.BAD_SIGNATURE


def test_rsa_signature_shorter_than_the_modulus():
    signature = lief.PE.Signature.parse(get_sample("pkcs7/wintrustpadded.p7b"))
    assert signature is not None
    assert signature.check(SKIP_CERT_TIME) == FLAGS.OK

    encrypted_digest = bytes(signature.signers[0].encrypted_digest)
    encrypted_digest_der = b"\x04\x82\x01\x00" + encrypted_digest
    # Keep the enclosing lengths unchanged with an empty unauthenticated field.
    truncated_digest_der = b"\x04\x81\xff" + encrypted_digest[:-1] + b"\xa1\x00"
    assert len(encrypted_digest_der) == len(truncated_digest_der)

    raw_signature = bytes(signature.raw_der)
    assert raw_signature.count(encrypted_digest_der) == 1

    truncated = lief.PE.Signature.parse(
        list(raw_signature.replace(encrypted_digest_der, truncated_digest_der, 1))
    )
    assert truncated is not None
    assert truncated.check(SKIP_CERT_TIME) == FLAGS.BAD_SIGNATURE


@pytest.mark.private
def test_ghsa_5v4f_587x_hppp():
    signature = lief.PE.Signature.parse(
        get_sample("private/pkcs7/ghsa_5v4f_587x_hppp.p7b")
    )
    assert signature is not None

    (signer,) = signature.signers
    assert bytes(signer.encrypted_digest) == b"\x75"
    assert signer.cert is not None

    rsa = signer.cert.rsa_info
    assert rsa is not None

    assert rsa.key_size == 2048
    assert signature.check() == FLAGS.BAD_SIGNATURE

    pe = parse_pe("private/PE/ghsa_5v4f_587x_hppp.pe")
    (pe_signature,) = pe.signatures
    assert bytes(pe_signature.signers[0].encrypted_digest) == b"\x75"
    assert pe.verify_signature() == FLAGS.BAD_SIGNATURE
