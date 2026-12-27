import hashlib

import lief
import pytest

from utils import get_sample, parse_pe


@pytest.mark.private
def test_hash_only_uses_the_indirect_data_algorithm():
    binary = parse_pe("PE/PE32_x86-64_binary_avast-free-antivirus-setup-online.exe")
    signature = lief.PE.Signature.parse(
        get_sample("private/pkcs7/indirect_data_algorithm_only.p7b")
    )
    assert signature is not None

    assert signature.digest_algorithm == lief.PE.ALGORITHMS.SHA_384
    assert signature.content_info.digest_algorithm == lief.PE.ALGORITHMS.SHA_256

    assert binary.verify_signature(signature) & (
        lief.PE.Signature.VERIFICATION_FLAGS.INCONSISTENT_DIGEST_ALGORITHM
    )

    assert (
        binary.verify_signature(
            signature, lief.PE.Signature.VERIFICATION_CHECKS.HASH_ONLY
        )
        == lief.PE.Signature.VERIFICATION_FLAGS.OK
    )


@pytest.mark.private
def test_unsupported_digest_algorithm():
    binary = parse_pe("PE/PE32_x86-64_binary_avast-free-antivirus-setup-online.exe")
    unsupported = lief.PE.Signature.parse(
        get_sample("private/pkcs7/unsupported_digest_algorithm.p7b")
    )
    assert unsupported is not None
    assert unsupported.digest_algorithm == lief.PE.ALGORITHMS.UNKNOWN
    assert unsupported.content_info.digest_algorithm == lief.PE.ALGORITHMS.UNKNOWN
    assert len(unsupported.content_info.digest) == 0

    # An empty digest must not match the digest that can't be computed
    assert (
        binary.verify_signature(
            unsupported, lief.PE.Signature.VERIFICATION_CHECKS.HASH_ONLY
        )
        & lief.PE.Signature.VERIFICATION_FLAGS.BAD_DIGEST
    )


@pytest.mark.parametrize(
    "file",
    ["nested_truncated.p7b", "nested_truncated_second.p7b"],
)
@pytest.mark.private
def test_nested_signatures_have_independent_der(file: str):
    signature = lief.PE.Signature.parse(get_sample(f"private/pkcs7/{file}"))
    assert signature is not None

    nested = [
        attr.signature
        for attr in signature.signers[0].unauthenticated_attributes
        if isinstance(attr, lief.PE.MsSpcNestedSignature)
    ]
    expected_count = 1 if file == "nested_truncated_second.p7b" else 2

    assert [hashlib.sha256(sig.raw_der).hexdigest() for sig in nested] == [
        "75d31659e445df5f0eac896b15a8e0eae533be5a40d6c1784511ef5578f5d4d8"
    ] * expected_count


@pytest.mark.private
def test_nested_signatures_depth():
    signature = lief.PE.Signature.parse(
        get_sample("private/pkcs7/nested_signatures.p7b")
    )
    assert signature is not None

    depth = 0
    while attributes := list(signature.signers[0].unauthenticated_attributes):
        assert isinstance(attributes[0], lief.PE.MsSpcNestedSignature)
        signature = attributes[0].signature
        depth += 1
    assert depth <= 16


@pytest.mark.private
def test_nested_countersignatures_depth():
    signature = lief.PE.Signature.parse(
        get_sample("private/pkcs7/nested_countersignatures.p7b")
    )
    assert signature is not None

    signer = signature.signers[0]
    depth = 0
    while attributes := list(signer.unauthenticated_attributes):
        assert isinstance(attributes[0], lief.PE.PKCS9CounterSignature)
        signer = attributes[0].signer
        depth += 1
    assert depth <= 16
