/* Copyright 2017 - 2026 R. Thomas
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <algorithm>
#include <cstring>
#include <fstream>
#include <memory>

#include <mbedtls/x509_crt.h>

#include "LIEF/utils.hpp"


#include "LIEF/BinaryStream/ASN1Reader.hpp"
#include "LIEF/BinaryStream/SpanStream.hpp"
#include "LIEF/BinaryStream/VectorStream.hpp"

#include "LIEF/PE/utils.hpp"

#include "LIEF/PE/signature/GenericContent.hpp"
#include "LIEF/PE/signature/PKCS9TSTInfo.hpp"
#include "LIEF/PE/signature/Signature.hpp"
#include "LIEF/PE/signature/SignatureParser.hpp"
#include "LIEF/PE/signature/SpcIndirectData.hpp"

#include "LIEF/PE/signature/Attribute.hpp"
#include "LIEF/PE/signature/attributes/ContentType.hpp"
#include "LIEF/PE/signature/attributes/GenericType.hpp"
#include "LIEF/PE/signature/attributes/MsCounterSign.hpp"
#include "LIEF/PE/signature/attributes/MsManifestBinaryID.hpp"
#include "LIEF/PE/signature/attributes/MsSpcNestedSignature.hpp"
#include "LIEF/PE/signature/attributes/MsSpcStatementType.hpp"
#include "LIEF/PE/signature/attributes/PKCS9AtSequenceNumber.hpp"
#include "LIEF/PE/signature/attributes/PKCS9CounterSignature.hpp"
#include "LIEF/PE/signature/attributes/PKCS9MessageDigest.hpp"
#include "LIEF/PE/signature/attributes/PKCS9SigningTime.hpp"
#include "LIEF/PE/signature/attributes/SigningCertificateV2.hpp"
#include "LIEF/PE/signature/attributes/SpcRelaxedPeMarkerCheck.hpp"
#include "LIEF/PE/signature/attributes/SpcSpOpusInfo.hpp"

#include "LIEF/PE/signature/OIDToString.hpp"

#include "internal_utils.hpp"
#include "logging.hpp"
#include "mbedtls_init.hpp"

namespace LIEF::PE {

inline uint8_t stream_get_tag(BinaryStream& stream) {
  if (auto tag = stream.peek<uint8_t>()) {
    return *tag;
  }
  return 0;
}

result<Signature> SignatureParser::parse(std::string_view path) {
  std::ifstream binary(std::string(path), std::ios::in | std::ios::binary);
  if (!binary) {
    LIEF_ERR("Failed to open {}", path);
    return make_error_code(lief_errors::file_error);
  }
  binary.unsetf(std::ios::skipws);
  auto size = istream_size(binary);
  if (!size) {
    LIEF_ERR("Failed to determine the size of '{}'", path);
    return make_error_code(lief_errors::file_error);
  }

  std::vector<uint8_t> raw_blob(*size, 0);
  binary.read(reinterpret_cast<char*>(raw_blob.data()), raw_blob.size());
  raw_blob.resize(size_t(binary.gcount()));
  return SignatureParser::parse(std::move(raw_blob));
}

result<Signature> SignatureParser::parse(std::vector<uint8_t> data,
                                         bool skip_header) {
  if (data.size() < 10) {
    return make_error_code(lief_errors::read_error);
  }
  auto stream = std::make_unique<VectorStream>(std::move(data));
  if (skip_header) {
    stream->increment_pos(8);
  }

  auto sig = SignatureParser::parse_signature(*stream, /*depth=*/0);
  if (!sig) {
    LIEF_ERR("Failed to parse signature");
    return make_error_code(sig.error());
  }
  return sig.value();
}


result<Signature> SignatureParser::parse(BinaryStream& stream, bool skip_header) {
  if (skip_header) {
    stream.increment_pos(8);
  }
  return parse_signature(stream, /*depth=*/0);
}

result<Signature> SignatureParser::parse_signature(BinaryStream& stream,
                                                   uint32_t depth) {
  mbedtls_init();

  Signature signature;
  if (VectorStream::classof(stream)) {
    signature.original_raw_signature_ =
        static_cast<VectorStream&>(stream).content();
  } else if (SpanStream::classof(stream)) {
    signature.original_raw_signature_ = static_cast<SpanStream&>(stream).content();
  }
  ASN1Reader asn1r(stream);
  auto tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);
  if (!tag) {
    LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(), stream.pos());
    return make_error_code(tag.error());
  }

  auto oid = asn1r.read_oid();
  if (!oid) {
    LIEF_INFO("Failed to read OID value (pos: {})", stream.pos());
    return make_error_code(oid.error());
  }
  std::string& oid_str = oid.value();

  if (oid_str != /* pkcs7-signedData */ "1.2.840.113549.1.7.2") {
    LIEF_INFO("Expected OID pkcs7-signed-data at {:d} but got {}", stream.pos(),
              oid_to_string(oid_str));
    return make_error_code(lief_errors::read_error);
  }

  tag =
      asn1r.read_tag(MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 0);
  if (!tag) {
    LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(), stream.pos());
    return make_error_code(tag.error());
  }
  tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);
  if (!tag) {
    LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(), stream.pos());
    return make_error_code(tag.error());
  }

  /*
   * Defined in https://tools.ietf.org/html/rfc2315
   * SignedData ::= SEQUENCE {
   *   version          Version,
   *   digestAlgorithms DigestAlgorithmIdentifiers,
   *   contentInfo      ContentInfo,
   *   certificates
   *     [0] IMPLICIT ExtendedCertificatesAndCertificates OPTIONAL,
   *   crls
   *     [1] IMPLICIT CertificateRevocationLists OPTIONAL,
   *   signerInfos SignerInfos
   * }
   *
   * Version ::= INTEGER
   * DigestAlgorithmIdentifiers ::= SET OF DigestAlgorithmIdentifier
   * SignerInfos ::= SET OF SignerInfo
   *
   *
   * SignerInfo ::= SEQUENCE {
   *      version Version,
   *      issuerAndSerialNumber IssuerAndSerialNumber,
   *      digestAlgorithm DigestAlgorithmIdentifier,
   *      authenticatedAttributes
   *        [0] IMPLICIT Attributes OPTIONAL,
   *      digestEncryptionAlgorithm
   *        DigestEncryptionAlgorithmIdentifier,
   *      encryptedDigest EncryptedDigest,
   *      unauthenticatedAttributes
   *        [1] IMPLICIT Attributes OPTIONAL
   * }
   *
   */

  // ==============================================================================
  // Version
  //
  // Version ::= INTEGER
  // ==============================================================================
  auto version = asn1r.read_int();
  if (!version) {
    LIEF_INFO("Failed to parse version (pos: {:d})", stream.pos());
    return make_error_code(version.error());
  }
  const int32_t version_val = version.value();
  LIEF_DEBUG("PKCS7 signed data version: {:d}", version_val);
  if (version_val != 1) {
    LIEF_INFO("PKCS7 signed data version is not 1 ({:d})", version_val);
    return make_error_code(lief_errors::not_supported);
  }
  signature.version_ = version_val;

  // ==============================================================================
  // Digest Algorithms
  //
  // DigestAlgorithmIdentifiers ::= SET OF DigestAlgorithmIdentifier
  // ==============================================================================
  tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET);
  if (!tag) {
    LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(), stream.pos());
    return make_error_code(tag.error());
  }
  const uintptr_t end_set = stream.pos() + tag.value();
  std::vector<oid_t> algorithms;
  while (stream.pos() < end_set) {
    const size_t current_p = stream.pos();
    auto alg = asn1r.read_alg();
    if (!alg) {
      LIEF_INFO("Failed to parse signed data digest algorithm (pos: {:d})",
                stream.pos());
      break;
    }
    if (stream.pos() == current_p) {
      break;
    }
    LIEF_DEBUG("PKCS7 signed data digest algorithms: {}",
               oid_to_string(alg.value()));
    algorithms.push_back(std::move(alg.value()));
  }

  if (algorithms.empty()) {
    LIEF_INFO("PKCS7 signed data digest algorithms: No algorithms found");
    return make_error_code(lief_errors::read_error);
  }

  if (algorithms.size() > 1) {
    LIEF_INFO("PKCS7 signed data digest algorithms: {:d} algorithms found, "
              "expecting only 1",
              algorithms.size());
    return make_error_code(lief_errors::read_error);
  }

  ALGORITHMS algo = algo_from_oid(algorithms.back());
  if (algo == ALGORITHMS::UNKNOWN) {
    LIEF_WARN("LIEF does not handle algorithm {}", algorithms.back());
  } else {
    signature.digest_algorithm_ = algo;
  }


  // Content Info
  // =========================================================
  tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);
  if (!tag) {
    LIEF_INFO("Wrong tag: {}, failed to parse content info (pos: {:d})",
              asn1r.get_str_tag(), stream.pos());
    return make_error_code(tag.error());
  }

  /* Content Info */ {
    const size_t raw_content_size = tag.value();
    SpanStream content_info_stream{stream.p(), tag.value()};

    range_t range = {0, 0};
    if (auto content_info = parse_content_info(content_info_stream, range)) {
      if (!SpcIndirectData::classof(&content_info->value())) {
        content_info_stream.setpos(0);
        ASN1Reader asn1r(content_info_stream);
        auto content_type = asn1r.read_oid();
        if (!content_type) {
          return make_error_code(content_type.error());
        }
        const std::string& ctype_str = content_type.value();
        LIEF_WARN("Expecting SPC_INDIRECT_DATA at {:d} but got {}", stream.pos(),
                  oid_to_string(ctype_str));
        return make_error_code(lief_errors::read_error);
      }
      signature.content_info_ = std::move(*content_info);
      signature.content_info_start_ = stream.pos() + range.start;
      signature.content_info_end_ = stream.pos() + range.end;
      LIEF_DEBUG("ContentInfo range: {:d} -> {:d}", signature.content_info_start_,
                 signature.content_info_end_);
    } else {
      LIEF_INFO("Failed to parse pkcs7-signed-data.content-info");
    }
    stream.increment_pos(raw_content_size);
  }

  // X509 Certificates (optional)
  // =========================================================

  tag = asn1r.read_tag(/* certificates */
                       MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC
  );
  if (tag) {
    LIEF_DEBUG("Parse pkcs7-signed-data.certificates offset: {:d}", stream.pos());
    SpanStream certificate_stream{stream.p(), tag.value()};
    stream.increment_pos(tag.value());

    auto certificates = parse_certificates(certificate_stream);
    if (certificates) {
      // Makes chain
      signature.certificates_ = std::move(*certificates);
    } else {
      LIEF_INFO("Failed to parse pkcs7-signed-data.certificates");
    }
  }

  // CRLS (optional)
  // =========================================================
  tag = asn1r.read_tag(/* certificates */
                       MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1
  );
  if (tag) {
    LIEF_DEBUG("Parse pkcs7-signed-data.crls offset: {:d}", stream.pos());
    const size_t crls_size = tag.value();
    // TODO(romain): Process crls certificates
    stream.increment_pos(crls_size);
  }

  // SignerInfos
  // =========================================================
  tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET);
  if (tag) {
    LIEF_DEBUG("Parse pkcs7-signed-data.signer-infos offset: {:d}", stream.pos());
    const size_t raw_content_size = tag.value();
    SpanStream signers_stream{stream.p(), raw_content_size};
    stream.increment_pos(raw_content_size);
    auto signer_info = parse_signer_infos(signers_stream, depth);
    if (!signer_info) {
      LIEF_INFO("Failed to parse pkcs7-signed-data.signer-infos");
    } else {
      signature.signers_ = std::move(signer_info.value());
    }
  }

  // Tied signer info with x509 certificates
  for (SignerInfo& signer : signature.signers_) {
    const x509* crt = signature.find_crt_issuer(signer.issuer(),
                                                as_vector(signer.serial_number()));
    if (crt != nullptr) {
      signer.cert_ = std::make_unique<x509>(*crt);
    } else {
      LIEF_INFO("Failed to find x509 certificate associated with signer '{}'",
                signer.issuer());
    }

    for (std::unique_ptr<Attribute>& attr : signer.unauthenticated_attributes_) {
      auto* counter = attr->cast<PKCS9CounterSignature>();
      if (counter == nullptr) {
        continue;
      }

      SignerInfo& cs_signer = counter->signer_;
      const x509* crt =
          signature.find_crt_issuer(cs_signer.issuer(),
                                    as_vector(cs_signer.serial_number()));
      if (crt != nullptr) {
        cs_signer.cert_ = std::make_unique<x509>(*crt);
      } else {
        LIEF_INFO("Failed to find x509 certificate associated with signer '{}'",
                  cs_signer.issuer());
      }
    }
  }

  return signature;
}

result<ContentInfo> SignatureParser::parse_content_info(BinaryStream& stream,
                                                        range_t& range) {
  // ==============================================================================
  // ContentInfo
  // ContentInfo ::= SEQUENCE {
  //   contentType ContentType,
  //   content     [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL
  // }
  // ContentType ::= OBJECT IDENTIFIER
  // ==============================================================================
  ContentInfo content_info;
  ASN1Reader asn1r(stream);

  auto content_type = asn1r.read_oid();
  if (!content_type) {
    LIEF_INFO("Failed to parse content-info.content-type (pos: {:d})",
              stream.pos());
    return make_error_code(content_type.error());
  }

  const std::string& ctype_str = content_type.value();
  LIEF_DEBUG("Content info content type: {}", oid_to_string(ctype_str));

  if (ctype_str == /* SPC_INDIRECT_DATA_CONTEXT */ "1.3.6.1.4.1.311.2.1.4") {
    auto spc_indirect_data = parse_spc_indirect_data(stream, range);
    if (spc_indirect_data) {
      content_info.value_ = std::move(*spc_indirect_data);
      return content_info;
    }

    LIEF_WARN("Failed to parse SPC_INDIRECT_DATA (pos={})", stream.pos());
    auto generic = std::make_unique<GenericContent>(ctype_str);
    stream.setpos(0);
    generic->raw_ = {stream.p(), stream.end()};
    content_info.value_ = std::move(generic);
    return content_info;
  }

  if (ctype_str == /* PKCS9 TSTInfo */ "1.2.840.113549.1.9.16.1.4") {
    auto tstinfo = parse_pkcs9_tstinfo(stream);
    if (tstinfo) {
      content_info.value_ = std::move(*tstinfo);
      return content_info;
    }
    LIEF_WARN("Failed to parse PKCS9 TSTInfo (pos={})", stream.pos());
    auto generic = std::make_unique<GenericContent>(ctype_str);
    stream.setpos(0);
    generic->raw_ = {stream.p(), stream.end()};
    content_info.value_ = std::move(generic);
    return content_info;
  }

  LIEF_INFO("ContentInfo: Unknown OID ({})", ctype_str);
  auto generic = std::make_unique<GenericContent>(ctype_str);
  generic->raw_ = {stream.p(), stream.end()};
  content_info.value_ = std::move(generic);
  return content_info;
}

result<std::unique_ptr<SpcIndirectData>>
    SignatureParser::parse_spc_indirect_data(BinaryStream& stream,
                                             range_t& range) {
  // ==============================================================================
  // Then process SpcIndirectDataContent, which has this structure:
  //
  // SpcIndirectDataContent ::= SEQUENCE {
  //  data          SpcAttributeTypeAndOptionalValue,
  //  messageDigest DigestInfo
  // }
  //
  // SpcAttributeTypeAndOptionalValue ::= SEQUENCE {
  //  type  ObjectID, // Should be SPC_PE_IMAGE_DATA
  //  value [0] EXPLICIT ANY OPTIONAL
  // }
  //
  // DigestInfo ::= SEQUENCE {
  //  digestAlgorithm  AlgorithmIdentifier,
  //  digest           OCTETSTRING
  // }
  //
  // AlgorithmIdentifier ::= SEQUENCE {
  //  algorithm  ObjectID,
  //  parameters [0] EXPLICIT ANY OPTIONAL
  // }
  // ==============================================================================
  ASN1Reader asn1r(stream);
  auto indirect_data = std::make_unique<SpcIndirectData>();
  auto tag =
      asn1r.read_tag(/* [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL */
                     MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED
      );
  if (!tag) {
    LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(), stream.pos());
    return make_error_code(tag.error());
  }
  range.end = stream.size();

  tag = asn1r.read_tag(/* SpcIndirectDataContent */
                       MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE
  );
  if (!tag) {
    LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(), stream.pos());
    return make_error_code(tag.error());
  }

  range.start = stream.pos();
  tag = asn1r.read_tag(/* SpcAttributeTypeAndOptionalValue */
                       MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE
  );
  if (!tag) {
    LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(), stream.pos());
    return make_error_code(tag.error());
  }

  // SpcAttributeTypeAndOptionalValue.type
  auto spc_attr_type = asn1r.read_oid();
  if (!spc_attr_type) {
    LIEF_INFO(
        "Failed to parse spc-attribute-type-and-optional-value.type (pos: {:d})",
        stream.pos()
    );
    return make_error_code(spc_attr_type.error());
  }
  const std::string& spc_attr_type_str = spc_attr_type.value();
  LIEF_DEBUG("SPC attribute type and optional value type: {}",
             oid_to_string(spc_attr_type_str));
  std::optional<SpcPeImageData> image_data;
  if (spc_attr_type_str == /* SPC_PE_IMAGE_DATA */ "1.3.6.1.4.1.311.2.1.15") {
    tag = asn1r.read_tag(/* SpcPeImageData ::= SEQUENCE */
                         MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE
    );

    if (!tag) {
      LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(), stream.pos());
      return make_error_code(tag.error());
    }

    /* SpcPeImageData */ {
      const size_t length = tag.value();
      SpanStream spc_data_stream{stream.p(), length};
      stream.increment_pos(spc_data_stream.size());
      if (auto spc_data = parse_spc_pe_image_data(spc_data_stream)) {
        image_data = std::move(*spc_data);
        indirect_data->file_ = std::move(image_data->file);
        indirect_data->flags_ = image_data->flags;
      } else {
        LIEF_INFO("Failed to parse SpcPeImageData");
      }
    }
  } else if (spc_attr_type_str ==
                 /* SPC_LINK_(TYPE_2) */ "1.3.6.1.4.1.311.2.1.25" ||
             spc_attr_type_str == /* SPC_LINK_(TYPE_3) */ "1.3.6.1.4.1.311.2.1.28")
  {

    tag = asn1r.read_tag(/* SpcLink / URL ::= STRING */
                         MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC |
                         MBEDTLS_ASN1_INTEGER
    );

    if (!tag) {
      LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(), stream.pos());
      return make_error_code(tag.error());
    }
    const size_t length = tag.value();
    SpanStream spc_data_stream{stream.p(), length};
    stream.increment_pos(spc_data_stream.size());
    if (auto link = parse_spc_link(spc_data_stream)) {
      LIEF_DEBUG("SpcIndirectData.url = {}", *link);
      indirect_data->url_ = link.value();
    } else {
      LIEF_INFO("Failed to parse SpcLink");
    }
  } else {
    LIEF_WARN("Expecting OID SPC_PE_IMAGE_DATA or SPC_LINK at {:d} but got {}",
              stream.pos(), oid_to_string(spc_attr_type_str));
    return make_error_code(lief_errors::read_error);
  }

  // ================================================
  // DigestInfo ::= SEQUENCE
  // ================================================
  tag = asn1r.read_tag(/* DigestInfo */
                       MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE
  );

  if (!tag) {
    LIEF_INFO("Wrong tag {} for DigestInfo ::= SEQUENCE (pos: {:d})",
              asn1r.get_str_tag(), stream.pos());
    return make_error_code(tag.error());
  }

  auto alg_identifier = asn1r.read_alg();
  if (!alg_identifier) {
    LIEF_INFO("Failed to parse "
              "SignedData.contentInfo.messageDigest.digestAlgorithm (pos: {:d})",
              stream.pos());
    return make_error_code(alg_identifier.error());
  }

  LIEF_DEBUG("SPC indirect data content digest algorithm: {}",
             oid_to_string(alg_identifier.value()));
  ALGORITHMS algo = algo_from_oid(alg_identifier.value());
  if (algo == ALGORITHMS::UNKNOWN) {
    LIEF_WARN("LIEF does not handle {}", alg_identifier.value());
  } else {
    indirect_data->digest_algorithm_ = algo;
  }

  // From the documentation:
  //  The value must match the digestAlgorithm value specified
  //  in SignerInfo and the parent PKCS #7 digestAlgorithms fields.
  auto digest = asn1r.read_octet_string();
  if (!digest) {
    LIEF_INFO(
        "Failed to parse SignedData.contentInfo.messageDigest.digest (pos={})",
        stream.pos()
    );
    return make_error_code(digest.error());
  }
  indirect_data->digest_ = std::move(digest.value());
  LIEF_DEBUG("SPC indirect data content digest: {}",
             hex_dump(indirect_data->digest_));
  if (image_data) {
    parse_page_hashes(*image_data, *indirect_data);
  }
  return indirect_data;
}

result<SignatureParser::x509_certificates_t>
    SignatureParser::parse_certificates(BinaryStream& stream) {
  ASN1Reader asn1r(stream);

  x509_certificates_t certificates;
  const uint64_t cert_end_p = stream.size();
  while (stream.pos() < cert_end_p) {
    // CMS CertificateChoices (RFC 5652) allows non-X509 entries
    // tagged [0]..[3] IMPLICIT (extendedCertificate, v1AttrCert, v2AttrCert,
    // otherCertificateFormat). mbedtls only handles the plain X509 SEQUENCE,
    // so peek the tag and skip those alternates, as well as the X509
    // certificates that mbedtls rejects.
    // TODO(romain): We might want to process these certificates
    const uint8_t tag = stream_get_tag(stream);
    if ((tag & MBEDTLS_ASN1_CONTEXT_SPECIFIC) != MBEDTLS_ASN1_CONTEXT_SPECIFIC) {
      if (auto cert = asn1r.read_cert()) {
        if constexpr (lief_logging_debug) {
          std::array<char, 1024> buffer = {0};
          mbedtls_x509_crt_info(buffer.data(), buffer.size(), "", cert->get());
          LIEF_DEBUG("\n{}\n", buffer.data());
        }
        certificates.emplace_back(cert->release());
        continue;
      }
      LIEF_WARN("Failed to parse X509 cert pkcs7-signed-data.certificates (pos: "
                "{:d}, idx: {})",
                stream.pos(), certificates.size());
    }

    auto skipped = asn1r.read_tag(tag);
    if (!skipped) {
      LIEF_WARN("Failed to skip CertificateChoices entry "
                "(tag: {:#04x}, pos: {:d}, idx: {})",
                tag, stream.pos(), certificates.size());
      return certificates;
    }
    LIEF_DEBUG("Skipping CertificateChoices entry "
               "(tag: {:#04x}, size: {}, idx: {})",
               tag, *skipped, certificates.size());
    stream.increment_pos(*skipped);
  }
  return certificates;
}


result<SignatureParser::signer_infos_t>
    SignatureParser::parse_signer_infos(BinaryStream& input, uint32_t depth,
                                        span<x509> timestamp_certificates) {
  constexpr int ASN1_CONSTRUCTED_SEQ =
      MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE;

  signer_infos_t infos;
  ASN1Reader outer(input);

  while (input.pos() < input.size()) {
    SignerInfo signer;
    auto tag = outer.read_tag(/* SignerInfo */ ASN1_CONSTRUCTED_SEQ);

    if (!tag) {
      LIEF_INFO(
          "Wrong tag: {} for pkcs7-signed-data.signer-infos SEQUENCE (pos: {:d})",
          outer.get_str_tag(), input.pos()
      );
      return make_error_code(tag.error());
    }

    SpanStream stream(input.p(), *tag);
    input.increment_pos(*tag);

    ASN1Reader asn1r(stream);

    // =======================================================
    // version Version
    // =======================================================
    auto version = asn1r.read_int();
    if (!version) {
      LIEF_INFO(
          "Failed to parse pkcs7-signed-data.signer-info.version (pos: {:d})",
          stream.pos()
      );
      return make_error_code(version.error());
    }

    signer.version_ = *version;
    if (*version == 1) {
      // =======================================================
      // IssuerAndSerialNumber ::= SEQUENCE {
      //   issuer       Name,
      //   serialNumber CertificateSerialNumber
      // }
      //
      // For Name see:
      // https://github.com/ARMmbed/mbedtls/blob/9e4d4387f07326fff227a40f76c25e5181b1b1e2/library/x509_crt.c#L1180
      // =======================================================
      tag = asn1r.read_tag(/* Name */ ASN1_CONSTRUCTED_SEQ);

      if (!tag) {
        LIEF_INFO("Wrong tag: {} for "
                  "pkcs7-signed-data.signer-infos.issuer-and-serial-number.issuer "
                  "(pos: {:d})",
                  asn1r.get_str_tag(), stream.pos());
        return make_error_code(tag.error());
      }

      auto issuer = asn1r.x509_read_names();
      if (!issuer) {
        LIEF_INFO("Failed to parse "
                  "pkcs7-signed-data.signer-infos.issuer-and-serial-number.issuer "
                  "(pos: {:d})",
                  stream.pos());
        return make_error_code(issuer.error());
      }

      LIEF_DEBUG("PKCS7 signed data signer infos issuer and serial number issuer: "
                 "{} (pos: {:d})",
                 issuer.value(), stream.pos());
      signer.issuer_ = std::move(issuer.value());

      auto sn = asn1r.x509_read_serial();
      if (!sn) {
        LIEF_INFO("Failed to parse "
                  "pkcs7-signed-data.signer-infos.issuer-and-serial-number.serial-"
                  "number (pos: {:d})",
                  stream.pos());
        return make_error_code(sn.error());
      }

      LIEF_DEBUG("pkcs7-signed-data.signer-infos.issuer-and-serial-number.serial-"
                 "number {}",
                 hex_dump(sn.value()));
      signer.serialno_ = std::move(sn.value());
    } else if (*version == 3 && !timestamp_certificates.empty()) {
      // CMS encodes subjectKeyIdentifier as an IMPLICIT [0] OCTET STRING.
      tag = asn1r.read_tag(MBEDTLS_ASN1_CONTEXT_SPECIFIC);
      if (!tag || *tag == 0) {
        return make_error_code(lief_errors::corrupted);
      }

      const span<const uint8_t> key_id(stream.p(), *tag);
      stream.increment_pos(*tag);

      const auto same_key_id = [key_id](const x509& cert) {
        const auto& id = cert.x509_cert_->subject_key_id;
        return id.len == key_id.size() &&
               std::equal(key_id.begin(), key_id.end(), id.p);
      };

      const auto certificate =
          std::find_if(timestamp_certificates.begin(),
                       timestamp_certificates.end(), same_key_id);

      if (certificate != timestamp_certificates.end()) {
        signer.cert_ = std::make_unique<x509>(*certificate);
        signer.issuer_ = certificate->issuer();
        signer.serialno_ = certificate->serial_number();
      }
    } else {
      LIEF_DEBUG("Unsupported signer info version {}", *version);
      return make_error_code(lief_errors::corrupted);
    }

    // =======================================================
    // Digest Encryption Algorithm
    // =======================================================
    {
      auto digest_alg = asn1r.read_alg();

      if (!digest_alg) {
        LIEF_INFO("Failed to parse "
                  "pkcs7-signed-data.signer-infos.digest-algorithm (pos: {:d})",
                  stream.pos());
        return make_error_code(digest_alg.error());
      }
      LIEF_DEBUG("PKCS7 signed data signer infos digest algorithm: {}",
                 oid_to_string(digest_alg.value()));

      ALGORITHMS dg_algo = algo_from_oid(digest_alg.value());
      if (dg_algo == ALGORITHMS::UNKNOWN) {
        LIEF_WARN("LIEF does not handle algorithm {}", digest_alg.value());
      } else {
        signer.digest_algorithm_ = dg_algo;
      }
    }

    // =======================================================
    // Authenticated Attributes
    // =======================================================
    {
      const uint64_t auth_attr_start = stream.pos();
      tag = asn1r.read_tag(/* authenticatedAttributes [0] IMPLICIT Attributes
                              OPTIONAL */
                           MBEDTLS_ASN1_CONSTRUCTED |
                           MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0
      );
      if (tag) {
        const uint64_t auth_attr_end = stream.pos() + tag.value();
        SpanStream auth_stream(stream.p(), tag.value());
        stream.increment_pos(auth_stream.size());
        auto authenticated_attributes = parse_attributes(auth_stream, depth);
        if (!authenticated_attributes) {
          LIEF_INFO("Failed to parse "
                    "pkcs7-signed-data.signer-infos.authenticated-attributes");
        } else {
          signer.raw_auth_data_ = {stream.start() + auth_attr_start,
                                   stream.start() + auth_attr_end};
          signer.authenticated_attributes_ =
              std::move(authenticated_attributes.value());
        }
      }
    }

    // =======================================================
    // Digest Encryption Algorithm
    // =======================================================
    {
      auto digest_enc_alg = asn1r.read_alg();
      if (!digest_enc_alg) {
        LIEF_INFO("Failed to parse "
                  "pkcs7-signed-data.signer-infos.digest-encryption-algorithm "
                  "(pos: {:d})",
                  stream.pos());
        return make_error_code(digest_enc_alg.error());
      }
      LIEF_DEBUG("PKCS7 signed data signer infos digest encryption algorithm: {}",
                 oid_to_string(digest_enc_alg.value()));

      ALGORITHMS dg_enc_algo = algo_from_oid(digest_enc_alg.value());
      if (dg_enc_algo == ALGORITHMS::UNKNOWN) {
        LIEF_WARN("LIEF does not handle algorithm {}", digest_enc_alg.value());
      } else {
        signer.digest_enc_algorithm_ = dg_enc_algo;
      }
    }

    // =======================================================
    // Encrypted Digest
    // =======================================================
    {
      auto enc_digest = asn1r.read_octet_string();
      if (!enc_digest) {
        LIEF_INFO("Failed to parse "
                  "pkcs7-signed-data.signer-infos.encrypted-digest (pos: {:d})",
                  stream.pos());
        return make_error_code(enc_digest.error());
      }
      LIEF_DEBUG("PKCS7 signed data signer infos encrypted digest: {}",
                 hex_dump(enc_digest.value()).substr(0, 10));
      signer.encrypted_digest_ = enc_digest.value();
    }

    // =======================================================
    // Unauthenticated Attributes
    // =======================================================
    {
      tag = asn1r.read_tag(/* unauthenticatedAttributes [1] IMPLICIT Attributes
                              OPTIONAL */
                           MBEDTLS_ASN1_CONSTRUCTED |
                           MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1
      );
      if (tag) {
        SpanStream unauth_stream(stream.p(), tag.value());
        stream.increment_pos(unauth_stream.size());
        auto unauthenticated_attributes = parse_attributes(unauth_stream, depth);
        if (!unauthenticated_attributes) {
          LIEF_INFO("Failed to parse "
                    "pkcs7-signed-data.signer-infos.unauthenticated-attributes");
        } else {
          signer.unauthenticated_attributes_ =
              std::move(unauthenticated_attributes.value());
        }
      }
    }

    if (stream.pos() != stream.size()) {
      return make_error_code(lief_errors::corrupted);
    }

    infos.push_back(std::move(signer));
  }
  return infos;
}


result<SignatureParser::attributes_t>
    SignatureParser::parse_attributes(BinaryStream& stream, uint32_t depth) {
  // Attributes ::= SET OF Attribute
  //
  // Attribute ::= SEQUENCE
  // {
  //    type       EncodedObjectID,
  //    values     AttributeSetValue
  // }
  static constexpr auto MAX_DEPTH = 16;
  if (depth >= MAX_DEPTH) {
    LIEF_WARN("Maximum number of nested signatures reached ({})", MAX_DEPTH);
    return make_error_code(lief_errors::corrupted);
  }

  attributes_t attributes;
  ASN1Reader asn1r(stream);

  while (stream) {
    auto tag = asn1r.read_tag(/* Attribute ::= SEQUENCE */
                              MBEDTLS_ASN1_SEQUENCE | MBEDTLS_ASN1_CONSTRUCTED
    );
    if (!tag) {
      LIEF_INFO("Failed to parse attribute (pos: {:d})", stream.pos());
      break;
    }

    auto oid = asn1r.read_oid();
    if (!oid) {
      LIEF_INFO("Failed to parse attribute.type (pos: {:d})", stream.pos());
      break;
    }
    tag = asn1r.read_tag(/* AttributeSetValue */
                         MBEDTLS_ASN1_SET | MBEDTLS_ASN1_CONSTRUCTED
    );
    if (!tag) {
      LIEF_DEBUG("Attribute values: Failed to get set for {}", oid.value());
      break;
    }
    const size_t value_set_size = tag.value();
    LIEF_DEBUG("Attribute values: {} ({:d} bytes)", oid_to_string(oid.value()),
               value_set_size);

    SpanStream value_stream(stream.p(), value_set_size);

    while (value_stream) {
      const uint64_t current_p = value_stream.pos();
      const std::string& oid_str = oid.value();

      if (oid_str == /* contentType */ "1.2.840.113549.1.9.3") {
        auto res = parse_content_type(value_stream);
        if (!res || res.value() == nullptr) {
          LIEF_INFO("Failed to parse content-type attribute");
        } else {
          attributes.push_back(std::move(res.value()));
        }
      } else if (oid_str == /* SpcSpOpusInfo */ "1.3.6.1.4.1.311.2.1.12") {
        auto res = parse_spc_sp_opus_info(value_stream);
        if (!res) {
          LIEF_INFO("Failed to parse spc-sp-opus-info attribute");
        } else {
          SpcSpOpusInfo info = std::move(res.value());
          attributes.push_back(std::make_unique<PE::SpcSpOpusInfo>(
              std::move(info.program_name), std::move(info.more_info)
          ));
        }
      } else if (oid_str == /* Ms-CounterSign */ "1.3.6.1.4.1.311.3.3.1" ||
                 oid_str == /* id-aa-signatureTimeStampToken */ "1.2.840.113549.1."
                                                                "9.16.2.14")
      {
        if (auto res = parse_ms_counter_sign(value_stream, depth + 1)) {
          attributes.push_back(std::move(*res));
        } else {
          LIEF_INFO("Failed to parse ms-counter-sign attribute");
        }
      } else if (oid_str == /* pkcs9-CounterSignature */ "1.2.840.113549.1.9.6") {
        auto res = parse_pkcs9_counter_sign(value_stream, depth + 1);
        if (!res) {
          LIEF_INFO("Failed to parse pkcs9-counter-sign attribute");
        } else {
          for (SignerInfo& signer : *res) {
            attributes.push_back(
                std::make_unique<PKCS9CounterSignature>(std::move(signer))
            );
          }
        }
      } else if (oid_str == /* Ms-SpcNestedSignature */ "1.3.6.1.4.1.311.2.4.1") {
        auto res = parse_ms_spc_nested_signature(value_stream, depth + 1);
        if (!res) {
          LIEF_INFO("Failed to parse ms-spc-nested-signature attribute");
        } else {
          attributes.push_back(
              std::make_unique<MsSpcNestedSignature>(std::move(res.value()))
          );
        }
      } else if (oid_str == /* pkcs9-MessageDigest */ "1.2.840.113549.1.9.4") {
        auto res = parse_pkcs9_message_digest(value_stream);
        if (!res) {
          LIEF_INFO("Failed to parse pkcs9-message-digest attribute");
        } else {
          attributes.push_back(
              std::make_unique<PKCS9MessageDigest>(std::move(res.value()))
          );
        }
      } else if (oid_str == /* Ms-SpcStatementType */ "1.3.6.1.4.1.311.2.1.11") {
        auto res = parse_ms_spc_statement_type(value_stream);
        if (!res) {
          LIEF_INFO("Failed to parse ms-spc-statement-type attribute");
        } else {
          attributes.push_back(
              std::make_unique<MsSpcStatementType>(std::move(res.value()))
          );
        }
      } else if (oid_str ==
                 /* pkcs9-at-SequenceNumber */ "1.2.840.113549.1.9.25.4")
      {
        auto res = parse_pkcs9_at_sequence_number(value_stream);
        if (!res) {
          LIEF_INFO("Failed to parse pkcs9-at-SequenceNumber attribute");
        } else {
          attributes.push_back(std::make_unique<PKCS9AtSequenceNumber>(*res));
        }
      } else if (oid_str == /* pkcs9-signing-time */ "1.2.840.113549.1.9.5") {
        auto res = parse_pkcs9_signing_time(value_stream);
        if (!res) {
          LIEF_INFO("Failed to parse pkcs9-signing-time attribute");
        } else {
          attributes.push_back(std::make_unique<PKCS9SigningTime>(*res));
        }
      } else if (oid_str ==
                 /* szOID_PLATFORM_MANIFEST_BINARY_ID */ "1.3.6.1.4.1.311.10.3.28")
      {
        if (auto res = parse_ms_platform_manifest_binary_id(value_stream)) {
          attributes.push_back(std::move(*res));
        } else {
          LIEF_INFO("Failed to parse ms-szoid-platform-manifest-binary-id");
        }
      } else if (oid_str ==
                 /* SPC_RELAXED_PE_MARKER_CHECK_OBJID */ "1.3.6.1.4.1.311.2.6.1")
      {
        if (auto res = parse_spc_relaxed_pe_marker_check(value_stream)) {
          attributes.push_back(std::move(*res));
        } else {
          LIEF_INFO("Failed to parse spc-relaxed-pe-marker-check");
        }
      } else if (oid_str ==
                 /* SIGNING_CERTIFICATE_V2 */ "1.2.840.113549.1.9.16.2.47")
      {
        if (auto res = parse_signing_certificate_v2(value_stream)) {
          attributes.push_back(std::move(*res));
        } else {
          LIEF_INFO("Failed to parse signing-certificate-v2");
        }
      } else {
        LIEF_INFO("Unknown OID: {}", oid_str);
        attributes.push_back(
            std::make_unique<GenericType>(oid_str, value_stream.content())
        );
        break;
      }

      if (current_p >= value_stream.pos()) {
        LIEF_INFO("Endless loop detected");
        break;
      }

      if (value_stream.pos() < value_stream.size()) {
        const uint32_t delta = value_stream.size() - value_stream.pos();
        LIEF_INFO("{}: {} bytes left", oid_str, delta);
      }
    }
    stream.increment_pos(value_set_size);
  }
  return attributes;
}

result<std::unique_ptr<Attribute>>
    SignatureParser::parse_content_type(BinaryStream& stream) {
  /*
   *
   * ContentType ::= OBJECT IDENTIFIER
   * Content type as defined in https://tools.ietf.org/html/rfc2315#section-6.8
   */

  ASN1Reader asn1r(stream);
  auto oid = asn1r.read_oid();
  if (!oid) {
    LIEF_INFO("Failed to parse content-type.oid (pos: {:d})", stream.pos());
    return make_error_code(oid.error());
  }
  const std::string& oid_str = oid.value();
  LIEF_DEBUG("Content type OID: {}", oid_to_string(oid_str));
  LIEF_DEBUG("Content type remaining bytes: {}", stream.size() - stream.pos());
  return std::unique_ptr<Attribute>{new ContentType{oid_str}};
}

result<SignatureParser::SpcSpOpusInfo>
    SignatureParser::parse_spc_sp_opus_info(BinaryStream& stream) {
  // SpcSpOpusInfo ::= SEQUENCE {
  //   programName        [0] EXPLICIT SpcString OPTIONAL,
  //   moreInfo           [1] EXPLICIT SpcLink   OPTIONAL
  // }
  LIEF_DEBUG("Parse spc-sp-opus-info");
  ASN1Reader asn1r(stream);
  SpcSpOpusInfo info;
  auto tag = asn1r.read_tag(/* SpcSpOpusInfo ::= SEQUENCE */
                            MBEDTLS_ASN1_SEQUENCE | MBEDTLS_ASN1_CONSTRUCTED
  );
  if (!tag) {
    LIEF_INFO("Wrong tag for spc-sp-opus-info SEQUENCE: {} (pos: {:d})",
              asn1r.get_str_tag(), stream.pos());
    return make_error_code(tag.error());
  }

  tag = asn1r.read_tag(/* programName [0] EXPLICIT SpcString OPTIONAL */
                       MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED
  );
  if (tag) {
    SpanStream spc_string_stream(stream.p(), tag.value());
    auto program_name = parse_spc_string(spc_string_stream);
    if (!program_name) {
      LIEF_INFO("Failed to parse spc-sp-opus-info.program-name");
    } else {
      info.program_name = program_name.value();
    }
    stream.increment_pos(spc_string_stream.size());
  }
  tag = asn1r.read_tag(/* moreInfo [1] EXPLICIT SpcLink OPTIONAL */
                       MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 1
  );
  if (tag) {
    SpanStream spc_link_stream(stream.p(), tag.value());
    auto more_info = parse_spc_link(spc_link_stream);
    if (!more_info) {
      LIEF_INFO("Failed to parse spc-sp-opus-info.more-info");
    } else {
      info.more_info = more_info.value();
    }
    stream.increment_pos(spc_link_stream.size());
  }
  return info;
}

result<std::unique_ptr<Attribute>>
    SignatureParser::parse_ms_counter_sign(BinaryStream& input, uint32_t depth) {
  /*
   * ```text
   * TSTInfo ::= SEQUENCE {
   *     version         INTEGER { v1(1) },
   *     policy          TSAPolicyId,
   *     messageImprint  MessageImprint,
   *         -- hash of the SignerInfo.signature octet string
   *     serialNumber    INTEGER,
   *     genTime         GeneralizedTime,
   *     accuracy        Accuracy                OPTIONAL,
   *     ordering        BOOLEAN                 DEFAULT FALSE,
   *     nonce           INTEGER                 OPTIONAL,
   *     tsa             [0] GeneralName         OPTIONAL, -- EXPLICIT (CHOICE)
   *     extensions      [1] IMPLICIT Extensions OPTIONAL
   * }
   *
   * TSAPolicyId ::= OBJECT IDENTIFIER
   *
   * MessageImprint ::= SEQUENCE {
   *     hashAlgorithm   AlgorithmIdentifier,
   *     hashedMessage   OCTET STRING
   * }
   *
   * Accuracy ::= SEQUENCE {
   *     seconds         INTEGER                 OPTIONAL,
   *     millis      [0] INTEGER (1..999)        OPTIONAL, -- IMPLICIT
   *     micros      [1] INTEGER (1..999)        OPTIONAL  -- IMPLICIT
   * }
   * ```
   */
  constexpr int ASN1_SEQUENCE = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE;
  constexpr int ASN1_EXPLICIT_CONTENT =
      MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED;

  ASN1Reader outer(input);
  auto tag = outer.read_tag(ASN1_SEQUENCE);
  if (!tag) {
    return make_error_code(tag.error());
  }

  SpanStream stream{input.p(), *tag};
  input.increment_pos(*tag);
  ASN1Reader asn1r(stream);

  auto oid = asn1r.read_oid();
  if (!oid) {
    LIEF_INFO("Failed to read OID value (pos: {})", stream.pos());
    return make_error_code(oid.error());
  }
  std::string& oid_str = oid.value();

  if (oid_str != /* pkcs7-signedData */ "1.2.840.113549.1.7.2") {
    LIEF_INFO("Expected OID pkcs7-signed-data at {:d} but got {}", stream.pos(),
              oid_to_string(oid_str));
    return make_error_code(lief_errors::read_error);
  }

  tag = asn1r.read_tag(ASN1_EXPLICIT_CONTENT);
  if (!tag || *tag != stream.size() - stream.pos()) {
    return make_error_code(lief_errors::corrupted);
  }

  tag = asn1r.read_tag(ASN1_SEQUENCE);
  if (!tag || *tag != stream.size() - stream.pos()) {
    return make_error_code(lief_errors::corrupted);
  }

  auto counter_sig = std::make_unique<MsCounterSign>();

  /* ===========================================================================
   * SEQUENCE {
   *  version Version
   *  ...
   * }
   *
   * Version ::= INTEGER
   * ===========================================================================
   */
  {
    auto version = asn1r.read_int();
    if (!version) {
      LIEF_INFO("Failed to parse version (pos: {:d})", stream.pos());
      return make_error_code(version.error());
    }
    const int32_t version_val = version.value();
    LIEF_DEBUG("MS counter signature PKCS7 signed data version: {:d}",
               version_val);
    counter_sig->version_ = version.value();
  }

  /* ===========================================================================
   * SEQUENCE {
   *  ...
   *  digestAlgorithms  DigestAlgorithmIdentifiers,
   *  ...
   * }
   *
   * DigestAlgorithmIdentifiers ::= SET OF DigestAlgorithmIdentifier
   * ===========================================================================
   */
  {
    auto tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET);
    if (!tag) {
      LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(), stream.pos());
      return make_error_code(tag.error());
    }
    const uintptr_t end_set = stream.pos() + tag.value();
    std::vector<oid_t> algorithms;
    while (stream.pos() < end_set) {
      const size_t current_p = stream.pos();
      auto alg = asn1r.read_alg();
      if (!alg) {
        LIEF_INFO("Failed to parse signed data digest algorithm (pos: {:d})",
                  stream.pos());
        break;
      }

      if (stream.pos() == current_p) {
        break;
      }
      LIEF_DEBUG("MS counter signature PKCS7 signed data digest algorithms: {}",
                 oid_to_string(alg.value()));
      algorithms.push_back(std::move(alg.value()));
    }

    if (algorithms.empty()) {
      LIEF_INFO(
          "ms_counter_sig.pkcs7-signed-data.digest-algorithms no algorithms found"
      );
      return make_error_code(lief_errors::read_error);
    }

    if (algorithms.size() > 1) {
      LIEF_INFO(
          "ms_counter_sig.pkcs7-signed-data.digest-algorithms multiple algorithms"
      );
      return make_error_code(lief_errors::read_error);
    }
    counter_sig->digest_algorithm_ = algo_from_oid(algorithms.back());
  }

  /* ===========================================================================
   * SEQUENCE {
   *  ...
   *  contentInfo ContentInfo,
   *  ...
   * }
   * ===========================================================================
   */
  {
    auto tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);
    if (!tag) {
      LIEF_INFO("Wrong tag: {}, failed to parse content info (pos: {:d})",
                asn1r.get_str_tag(), stream.pos());
      return make_error_code(tag.error());
    }
    const size_t raw_content_size = tag.value();
    SpanStream content_info_stream{stream.p(), tag.value()};

    range_t range = {0, 0};
    if (auto content_info = parse_content_info(content_info_stream, range)) {
      counter_sig->content_info_ = std::move(*content_info);
      // signature.content_info_start_ = stream.pos() + range.start;
      // signature.content_info_end_   = stream.pos() + range.end;
      LIEF_DEBUG("ContentInfo range: {} -> {}", range.start, range.end);
    } else {
      LIEF_INFO("Failed to parse ms_counter_sig.pkcs7-signed-data.content-info");
    }
    stream.increment_pos(raw_content_size);
  }

  /* ===========================================================================
   * SEQUENCE {
   *  ...
   *  certificates [0]  CertificateSet OPTIONAL,
   *  ...
   * }
   * ===========================================================================
   */
  {
    auto tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED |
                              MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0);
    if (tag) {
      LIEF_DEBUG(
          "ms_counter_sig.pkcs7-signed-data.certificates (offset={}, size={})",
          stream.pos(), *tag
      );
      SpanStream certificate_stream{stream.p(), *tag};
      stream.increment_pos(*tag);

      auto certificates = parse_certificates(certificate_stream);
      if (certificates) {
        counter_sig->certificates_ = std::move(*certificates);
      } else {
        LIEF_INFO("Failed to parse ms_counter_sig.pkcs7-signed-data.certificates");
      }
    }
  }
  /* ===========================================================================
   * SEQUENCE {
   *  ...
   *  crls [1]  CertificateRevocationLists OPTIONAL,
   *  ...
   * }
   * ===========================================================================
   */
  {
    auto tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED |
                              MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1);
    if (tag) {
      LIEF_DEBUG("MS counter signature PKCS7 signed data CRLs offset: {:d}",
                 stream.pos());
      // TODO(romain): process
      SpanStream crls_stream{stream.p(), tag.value()};
      stream.increment_pos(tag.value());
    }
  }

  /* ===========================================================================
   * SEQUENCE {
   *  ...
   *  signerInfos       SignerInfos
   * }
   *
   * SignerInfos ::= SET OF SignerInfo
   * ===========================================================================
   */
  {
    auto tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET);
    if (tag) {
      LIEF_DEBUG(
          "MS counter signature PKCS7 signed data signer infos offset: {:d}",
          stream.pos()
      );
      const size_t raw_content_size = tag.value();
      SpanStream signers_stream{stream.p(), raw_content_size};
      stream.increment_pos(raw_content_size);
      if (auto signer_info = parse_signer_infos(signers_stream, depth,
                                                counter_sig->certificates_))
      {
        counter_sig->signers_ = std::move(signer_info.value());
      } else {
        LIEF_INFO("Failed to parse ms_counter_sig.pkcs7-signed-data.signer-infos");
      }
    }
  }

  if (stream.pos() != stream.size()) {
    return make_error_code(lief_errors::corrupted);
  }

  for (SignerInfo& signer : counter_sig->signers_) {
    if (signer.version() != 1) {
      continue;
    }
    const auto certificate =
        std::find_if(counter_sig->certificates_.begin(),
                     counter_sig->certificates_.end(),
                     [&signer](const x509& cert) {
                       return cert.issuer() == signer.issuer() &&
                              cert.serial_number() == signer.serialno_;
                     });
    if (certificate != counter_sig->certificates_.end()) {
      signer.cert_ = std::make_unique<x509>(*certificate);
    }
  }

  return counter_sig;
}

result<SignatureParser::signer_infos_t>
    SignatureParser::parse_pkcs9_counter_sign(BinaryStream& stream,
                                              uint32_t depth) {
  // counterSignature ATTRIBUTE ::= {
  //          WITH SYNTAX SignerInfo
  //          ID pkcs-9-at-counterSignature
  //  }
  LIEF_DEBUG("Parsing pkcs9-CounterSign ({} bytes)", stream.size());
  auto counter_sig = parse_signer_infos(stream, depth);
  if (!counter_sig) {
    LIEF_INFO("Failed to parse pkcs9-counter-signature");
    return make_error_code(counter_sig.error());
  }
  LIEF_DEBUG("PKCS9 counter signature remaining bytes: {}",
             stream.size() - stream.pos());
  return counter_sig.value();
}

result<Signature>
    SignatureParser::parse_ms_spc_nested_signature(BinaryStream& stream,
                                                   uint32_t depth) {
  const uint8_t* start = stream.p();
  ASN1Reader reader(stream);
  auto length = reader.read_tag(MBEDTLS_ASN1_SEQUENCE | MBEDTLS_ASN1_CONSTRUCTED);
  if (!length) {
    return make_error_code(length.error());
  }

  stream.increment_pos(*length);
  SpanStream value{span<const uint8_t>{start, stream.p()}};
  return parse_signature(value, depth);
}

result<std::vector<uint8_t>>
    SignatureParser::parse_pkcs9_message_digest(BinaryStream& stream) {
  ASN1Reader asn1r(stream);
  auto digest = asn1r.read_octet_string();
  if (!digest) {
    LIEF_INFO("Failed to process OCTET STREAM for attribute.pkcs9-message-digest "
              "(pos: {})",
              stream.pos());
    return make_error_code(digest.error());
  }
  const std::vector<uint8_t>& raw_digest = digest.value();
  LIEF_DEBUG("Attribute PKCS9 message digest: {}", hex_dump(raw_digest));
  LIEF_DEBUG("PKCS9 message digest remaining bytes: {}",
             stream.size() - stream.pos());
  return raw_digest;
}

result<oid_t> SignatureParser::parse_ms_spc_statement_type(BinaryStream& stream) {
  // SpcStatementType ::= SEQUENCE of OBJECT IDENTIFIER
  LIEF_DEBUG("Parsing Ms-SpcStatementType ({} bytes)", stream.size());
  ASN1Reader asn1r(stream);
  auto tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);
  if (!tag) {
    LIEF_INFO("Wrong tag for ms-spc-statement-type: {} (pos: {:d})",
              asn1r.get_str_tag(), stream.pos());
    return make_error_code(tag.error());
  }

  auto oid = asn1r.read_oid();
  if (!oid) {
    LIEF_INFO("Failed to parse ms-spc-statement-type.oid (pos: {:d})",
              stream.pos());
    return make_error_code(oid.error());
  }
  const oid_t& oid_str = oid.value();
  LIEF_DEBUG("MS SPC statement type OID: {}", oid_to_string(oid_str));
  LIEF_DEBUG("MS SPC statement type remaining bytes: {}",
             stream.size() - stream.pos());
  return oid_str;
}

result<int32_t>
    SignatureParser::parse_pkcs9_at_sequence_number(BinaryStream& stream) {
  LIEF_DEBUG("Parsing pkcs9-at-SequenceNumber ({} bytes)", stream.size());
  ASN1Reader asn1r(stream);
  auto value = asn1r.read_int();
  if (!value) {
    LIEF_INFO("PKCS9 at sequence number: Failed to parse integer");
    return make_error_code(value.error());
  }
  LIEF_DEBUG("PKCS9 at sequence number int: {}", value.value());
  LIEF_DEBUG("PKCS9 at sequence number remaining bytes: {}",
             stream.size() - stream.pos());
  return value.value();
}

result<std::string> SignatureParser::parse_spc_string(BinaryStream& stream) {
  // SpcString ::= CHOICE {
  //     unicode                 [0] IMPLICIT BMPSTRING,
  //     ascii                   [1] IMPLICIT IA5STRING
  // }
  LIEF_DEBUG("Parse SpcString ({} bytes)", stream.size());
  ASN1Reader asn1r(stream);
  auto choice = asn1r.read_tag(MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0);
  if (choice) {
    LIEF_DEBUG("SpcString: Unicode choice");
    const size_t length = choice.value();
    LIEF_DEBUG("SPC string program name length: {} (pos: {})", length,
               stream.pos());

    if (!stream.can_read<char16_t>(length / sizeof(char16_t))) {
      LIEF_INFO("Failed to read spc-string.program-name");
      return make_error_code(lief_errors::read_error);
    }
    ToggleEndianness endian(stream);

    auto progname = endian->read_u16string(length / sizeof(char16_t));
    if (!progname) {
      LIEF_INFO("Failed to read spc-string.program-name");
      return make_error_code(lief_errors::read_error);
    }

    return u16tou8_lossy(*progname);
  }

  // NOLINTNEXTLINE(bugprone-assignment-in-if-condition)
  if ((choice = asn1r.read_tag(MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1))) {
    LIEF_DEBUG("SpcString: ASCII choice");
    const size_t length = choice.value();
    const char* str = stream.read_array<char>(length);
    if (str == nullptr) {
      LIEF_INFO("Failed to read spc-string.program-name");
      return make_error_code(lief_errors::read_error);
    }
    std::string u8progname{str, str + length};
    LIEF_DEBUG("SPC string program name: {}", u8progname);
    return u8progname;
  }

  LIEF_INFO("Failed to select choice for SpcString (pos: {})", stream.pos());
  return make_error_code(lief_errors::read_error);
}

result<std::string> SignatureParser::parse_spc_link(BinaryStream& stream) {
  // SpcLink ::= CHOICE {
  //     url                     [0] IMPLICIT IA5STRING,
  //     moniker                 [1] IMPLICIT SpcSerializedObject,
  //     file                    [2] EXPLICIT SpcString
  // }
  LIEF_DEBUG("Parse SpcLink ({} bytes)", stream.size());
  ASN1Reader asn1r(stream);
  auto choice = asn1r.read_tag(/* url */ MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0);
  if (choice) {
    const size_t length = choice.value();
    const char* str = stream.read_array<char>(length);
    if (str == nullptr) {
      LIEF_INFO("Failed to read spc-link.url");
      return make_error_code(lief_errors::read_error);
    }
    std::string url{str, str + length};
    LIEF_DEBUG("SPC link URL: {}", url);
    return url;
  }

  // NOLINTNEXTLINE(bugprone-assignment-in-if-condition)
  if ((choice = asn1r.read_tag(/* moniker */ MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1))) {
    LIEF_INFO("Parsing spc-link.moniker is not supported");
    return make_error_code(lief_errors::not_supported);
  }

  // NOLINTNEXTLINE(bugprone-assignment-in-if-condition)
  if ((choice = asn1r.read_tag(/* file */ MBEDTLS_ASN1_CONTEXT_SPECIFIC | 2))) {
    LIEF_INFO("Parsing spc-link.file is not supported");
    return make_error_code(lief_errors::not_supported);
  }

  LIEF_INFO("Corrupted choice for spc-link (choice: {:#x})",
            stream_get_tag(stream));
  return make_error_code(lief_errors::corrupted);
}


result<SignatureParser::time_t>
    SignatureParser::parse_pkcs9_signing_time(BinaryStream& stream) {
  // See: https://tools.ietf.org/html/rfc2985#page-20
  // UTCTIME           :171116220536Z
  ASN1Reader asn1r(stream);
  auto tm = asn1r.x509_read_time();
  if (!tm) {
    LIEF_INFO("Failed to read pkcs9-signing-time (pos: {})", stream.pos());
    return make_error_code(tm.error());
  }
  std::unique_ptr<mbedtls_x509_time> time = std::move(tm.value());
  LIEF_DEBUG("PKCS9 signing time {}/{}/{}", time->day, time->mon, time->year);
  return SignatureParser::time_t{time->year, time->mon, time->day,
                                 time->hour, time->min, time->sec};
}

result<std::unique_ptr<Attribute>>
    SignatureParser::parse_ms_platform_manifest_binary_id(BinaryStream& stream) {
  // SET of UTF8STRING
  LIEF_DEBUG("Parsing szOID_PLATFORM_MANIFEST_BINARY_ID ({} bytes)",
             stream.size());
  ASN1Reader asn1r(stream);
  auto res = asn1r.read_utf8_string();
  if (res) {
    LIEF_DEBUG("  ID: {} (pos={})", *res, stream.pos());
    LIEF_DEBUG("MS platform manifest binary ID remaining bytes: {}",
               stream.size() - stream.pos());
    return std::make_unique<MsManifestBinaryID>(std::move(*res));
  }
  return make_error_code(res.error());
}

result<SignatureParser::generalized_time_t>
    SignatureParser::parse_generalized_time(BinaryStream& stream) {
  // See: https://tools.ietf.org/html/rfc3161#section-2.4.2
  // GeneralizedTime: YYYYMMDDhhmmss[.s...]Z
  ASN1Reader asn1r(stream);
  auto tag = asn1r.read_tag(MBEDTLS_ASN1_GENERALIZED_TIME);
  constexpr size_t WHOLE_SECONDS = 14; // YYYYMMDDhhmmss

  if (!tag || *tag < WHOLE_SECONDS + 1) {
    return make_error_code(lief_errors::corrupted);
  }

  span<const uint8_t> time_bytes(stream.p(), *tag);
  stream.increment_pos(*tag);
  if (time_bytes.back() != 'Z') {
    return make_error_code(lief_errors::corrupted);
  }

  // RFC 3161 permits fractional seconds. Validate the whole-second component
  // with the X.509 time reader and retain whether it has a fractional part.
  const bool fractional = time_bytes.size() > WHOLE_SECONDS + 1;
  if (fractional) {
    const auto first = time_bytes.begin() + WHOLE_SECONDS;
    const auto last = time_bytes.end() - 1;
    if (*first != '.' || last - first < 2 || last[-1] == '0' ||
        !std::all_of(
            first + 1, last, [](uint8_t c) { return c >= '0' && c <= '9'; }
        ))
    {
      return make_error_code(lief_errors::corrupted);
    }
  }

  std::array<uint8_t, WHOLE_SECONDS + 3> encoded_time{
      MBEDTLS_ASN1_GENERALIZED_TIME,
      WHOLE_SECONDS + 1,
  };
  std::copy_n(time_bytes.begin(), WHOLE_SECONDS, encoded_time.begin() + 2);
  encoded_time.back() = 'Z';

  SpanStream time_stream(encoded_time.data(), encoded_time.size());
  ASN1Reader time_reader(time_stream);
  auto time = time_reader.x509_read_time();
  if (!time) {
    return make_error_code(time.error());
  }

  const mbedtls_x509_time& value = **time;
  return generalized_time_t{
      {value.year, value.mon, value.day, value.hour, value.min, value.sec},
      fractional,
  };
}

result<std::unique_ptr<PKCS9TSTInfo>>
    SignatureParser::parse_pkcs9_tstinfo(BinaryStream& stream) {
  constexpr int ASN1_SEQUENCE = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE;
  constexpr int ASN1_CONTEXT_SPECIFIC =
      MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC;

  ASN1Reader asn1r(stream);

  auto tag = asn1r.read_tag(ASN1_CONTEXT_SPECIFIC);
  if (!tag || *tag != stream.size() - stream.pos()) {
    return make_error_code(lief_errors::corrupted);
  }

  auto raw = asn1r.read_octet_string();
  if (!raw || stream.pos() != stream.size()) {
    return make_error_code(lief_errors::corrupted);
  }

  SpanStream substream(*raw);
  ASN1Reader reader(substream);

  tag = reader.read_tag(ASN1_SEQUENCE);
  if (!tag || *tag != substream.size() - substream.pos()) {
    return make_error_code(lief_errors::corrupted);
  }

  auto version = reader.read_int();
  auto policy = reader.read_oid();
  if (!version || *version != 1 || !policy) {
    return make_error_code(lief_errors::corrupted);
  }

  // Read MessageImprint within its own SEQUENCE.
  tag = reader.read_tag(ASN1_SEQUENCE);
  if (!tag) {
    return make_error_code(tag.error());
  }

  SpanStream imprint_stream(substream.p(), *tag);
  substream.increment_pos(*tag);
  ASN1Reader imprint_reader(imprint_stream);

  auto algorithm = imprint_reader.read_alg();
  auto imprint = imprint_reader.read_octet_string();
  if (!algorithm || !imprint || imprint_stream.pos() != imprint_stream.size()) {
    return make_error_code(lief_errors::corrupted);
  }

  if (!reader.read_large_int()) {
    return make_error_code(lief_errors::corrupted);
  }

  // At this point we are at: TSTInfo.genTime (GeneralizedTime)
  auto gen_time = parse_generalized_time(substream);
  if (!gen_time) {
    return make_error_code(gen_time.error());
  }

  // Optional fields occur in this order. Their values do not participate in
  // the verification checks, but the original encoding is hashed as a whole.
  constexpr int OPTIONAL_TAGS[] = {
      ASN1_SEQUENCE,         MBEDTLS_ASN1_BOOLEAN,      MBEDTLS_ASN1_INTEGER,
      ASN1_CONTEXT_SPECIFIC, ASN1_CONTEXT_SPECIFIC | 1,
  };

  for (int optional_tag : OPTIONAL_TAGS) {
    if (auto len = reader.read_tag(optional_tag)) {
      substream.increment_pos(*len);
    }
  }

  if (substream.pos() != substream.size()) {
    return make_error_code(lief_errors::corrupted);
  }

  auto tstinfo = std::make_unique<PKCS9TSTInfo>();
  tstinfo->version_ = *version;
  tstinfo->imprint_algorithm_ = algo_from_oid(*algorithm);
  tstinfo->message_imprint_ = std::move(*imprint);
  tstinfo->encoded_content_ = std::move(*raw);
  tstinfo->gen_time_ = gen_time->time;
  tstinfo->has_fractional_seconds_ = gen_time->has_fractional_seconds;
  return tstinfo;
}

result<std::unique_ptr<Attribute>>
    SignatureParser::parse_spc_relaxed_pe_marker_check(BinaryStream& stream) {
  auto attr = std::make_unique<SpcRelaxedPeMarkerCheck>();
  ASN1Reader asn1r(stream);
  if (auto res = asn1r.read_int()) {
    int value = *res;
    attr->value(value);
    LIEF_DEBUG("SPC relaxed PE marker check: {}", value);
  } else {
    LIEF_INFO("Failed to read spc-relaxed-pe-marker-check");
    return make_error_code(res.error());
  }

  LIEF_DEBUG("SPC relaxed PE marker check remaining bytes: {}",
             stream.size() - stream.pos());
  return attr;
}


result<std::unique_ptr<Attribute>>
    SignatureParser::parse_signing_certificate_v2(BinaryStream& stream) {
  auto scertv2 = std::make_unique<SigningCertificateV2>();
  ASN1Reader asn1r(stream);
  uint64_t nextpos = stream.pos();
  /* certs SEQUENCE OF ESSCertIDv2 */ {
    auto tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);

    if (!tag) {
      LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(), stream.pos());
      return make_error_code(tag.error());
    }

    nextpos = stream.pos() + tag.value();

    /* ESSCertIDv2 ::= SEQUENCE */ {
      auto tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);
      if (!tag) {
        LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(), stream.pos());
        return make_error_code(tag.error());
      }

      /* hashAlgorithm AlgorithmIdentifier DEFAULT {algorithm id-sha256} */
      if (auto res = asn1r.read_alg()) {
        LIEF_DEBUG("SigningCertificateV2.certs.hashAlgorithm: {}", *res);
      } else {
        // Empty -> default value
        if (!asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)) {
          LIEF_INFO("Wrong tag: {} (pos: {:d})", asn1r.get_str_tag(),
                    stream.pos());
          return make_error_code(lief_errors::read_error);
        }
        // Default is algorithm id-sha256
      }
      /* certHash OCTET STRING */
      if (auto res = asn1r.read_octet_string()) {
        LIEF_DEBUG("SigningCertificateV2.certs.certHash: {}", hex_dump(*res));
      } else {
        LIEF_INFO(
            "Failed to read SigningCertificateV2.certs.certHash: {} (pos: {:d})",
            asn1r.get_str_tag(), stream.pos()
        );
        return make_error_code(res.error());
      }

      /* issuerSerial IssuerSerial OPTIONAL */
      tag = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);
      if (tag && *tag) {
        /* issuer       GeneralNames */
        if (auto tag =
                asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE))
        {
          // TODO(romain): Parse "GeneralNames"
          stream.increment_pos(*tag);
        } else {
          LIEF_INFO(
              "Failed to read SigningCertificateV2.certs.issuerSerial.issuer {} "
              "(pos: {:d})",
              asn1r.get_str_tag(), stream.pos()
          );
          return make_error_code(tag.error());
        }
        /* serialNumber CertificateSerialNumber := INTEGER */
        if (auto serial = asn1r.read_large_int()) {
          LIEF_DEBUG("SigningCertificateV2.certs.issuerSerial.serial: {}",
                     hex_dump(*serial));
        } else {
          LIEF_INFO(
              "Failed to read SigningCertificateV2.certs.issuerSerial.serial {} "
              "(pos: {:d})",
              asn1r.get_str_tag(), stream.pos()
          );
          return make_error_code(serial.error());
        }
      }
    }
  }
  {
    stream.setpos(nextpos);
    /* policies SEQUENCE OF PolicyInformation OPTIONAL */
    // TODO(romain): to parse
  }
  // auto res = reader.is_tag(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);
  LIEF_DEBUG("Signing certificate v2 remaining bytes: {}",
             stream.size() - stream.pos());
  return scertv2;
}

result<SignatureParser::SpcPeImageData>
    SignatureParser::parse_spc_pe_image_data(BinaryStream& stream) {
  LIEF_DEBUG("Parsing SpcPeImageData");
  ASN1Reader asn1r(stream);
  SpcPeImageData data;

  /* flags SpcPeImageFlags DEFAULT { includeResources } */
  auto flags = asn1r.read_bitstring();
  if (flags && !flags->empty()) {
    data.flags = flags->front();
    LIEF_DEBUG("SpcPeImageData.flags: {}", hex_dump(*flags));
  }

  /* file SpcLink [0] Optional. /!\ According to the documentation, it is not
   * optional.
   */
  if (auto file = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED |
                                 MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0))
  {
    if (auto url = asn1r.read_tag(MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0)) {
      LIEF_DEBUG("SpcPeImageData.url");
      // LIEF_WARN(SUBMISSION_MSG);
    } else if (auto moniker = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED |
                                             MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1))
    {
      LIEF_DEBUG("SpcPeImageData.moniker");
      if (stream.pos() + *moniker != stream.size()) {
        return make_error_code(lief_errors::read_error);
      }
      SpanStream serialized_object{stream.p(), *moniker};
      parse_page_hash_moniker(serialized_object, data);
    } else if (auto file = asn1r.read_tag(MBEDTLS_ASN1_CONSTRUCTED |
                                          MBEDTLS_ASN1_CONTEXT_SPECIFIC | 2))
    {
      LIEF_DEBUG("SpcPeImageData.file");
      if (auto unicode = asn1r.read_tag(MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0)) {
        size_t len = *unicode;
        LIEF_DEBUG("SpcPeImageData.file.unicode (len: {})", len);
        if (len > 0) {
          // LIEF_WARN(SUBMISSION_MSG);
        }
      } else if (auto ascii = asn1r.read_tag(MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1)) {
        LIEF_DEBUG("SpcPeImageData.file.ascii");
        // LIEF_WARN(SUBMISSION_MSG);
      } else {
        LIEF_INFO("SpcPeImageData.file: unknown type");
      }
    }
  }

  // SpcPeImageData ::= SEQUENCE {
  //   flags SpcPeImageFlags DEFAULT { includeResources },
  //   file  SpcLink
  // }
  //
  // SpcPeImageFlags ::= BIT STRING {
  //   includeResources          (0),
  //   includeDebugInfo          (1),
  //   includeImportAddressTable (2)
  // }
  //
  // SpcLink ::= CHOICE {
  //   url     [0] IMPLICIT IA5STRING,
  //   moniker [1] IMPLICIT SpcSerializedObject,
  //   file    [2] EXPLICIT SpcString
  // }
  //
  // SpcString ::= CHOICE {
  //   unicode [0] IMPLICIT BMPSTRING,
  //   ascii   [1] IMPLICIT IA5STRING
  // }
  return data;
}

void SignatureParser::parse_page_hash_moniker(BinaryStream& stream,
                                              SpcPeImageData& data) {
  // ```text
  // SpcLink ::= CHOICE {
  //     [...]
  //     moniker  [1] IMPLICIT SpcSerializedObject,
  //     [..]
  // }
  //
  // SpcSerializedObject ::= SEQUENCE {
  //     classId         SpcUuid,
  //     serializedData  OCTET STRING
  // }
  //
  // SpcUuid ::= OCTET STRING
  // ```

  // As documented in `Authenticode_PE.docx`
  static constexpr std::array PAGE_HASH_CLASS_ID = {
      0xa6, 0xb5, 0x86, 0xd5, 0xb4, 0xa1, 0x24, 0x66,
      0xae, 0x05, 0xa2, 0x17, 0xda, 0x8e, 0x60, 0xd6,
  };

  // Typical digest: SHA-1
  static constexpr auto SPC_PE_IMAGE_PAGE_HASHES_V1_OBJID =
      "1.3.6.1.4.1.311.2.3.1";

  // Typical digest: SHA-256
  static constexpr auto SPC_PE_IMAGE_PAGE_HASHES_V2_OBJID =
      "1.3.6.1.4.1.311.2.3.2";

  ASN1Reader reader(stream);
  const auto clsid = reader.read_octet_string();
  if (!clsid) {
    return;
  }

  const bool matches_clsid =
      std::equal(clsid->begin(), clsid->end(), PAGE_HASH_CLASS_ID.begin(),
                 PAGE_HASH_CLASS_ID.end());

  if (!matches_clsid) {
    return;
  }

  const auto length = reader.read_tag_to_end(MBEDTLS_ASN1_OCTET_STRING);
  if (!length) {
    return;
  }

  SpanStream serialized_data{stream.p(), *length};
  ASN1Reader attributes(serialized_data);

  // SpcAttributeTypeAndOptionalValue inside a SET OF.
  if (!attributes.read_tag_to_end(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET) ||
      !attributes.read_tag_to_end(MBEDTLS_ASN1_CONSTRUCTED |
                                  MBEDTLS_ASN1_SEQUENCE))
  {
    return;
  }

  const auto oid = attributes.read_oid();
  if (!oid) {
    return;
  }

  if (!attributes.read_tag_to_end(MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET)) {
    return;
  }

  std::optional<uint8_t> version;
  if (*oid == SPC_PE_IMAGE_PAGE_HASHES_V1_OBJID) {
    version = 1;
  } else if (*oid == SPC_PE_IMAGE_PAGE_HASHES_V2_OBJID) {
    version = 2;
  }

  if (!version) {
    return;
  }

  auto hashes = attributes.read_octet_string();
  if (hashes && serialized_data.pos() == serialized_data.size()) {
    data.page_hash_version = *version;
    data.page_hashes = std::move(*hashes);
  }
}

void SignatureParser::parse_page_hashes(const SpcPeImageData& data,
                                        SpcIndirectData& indirect_data) {
  if (data.page_hash_version == 0) {
    return;
  }

  const span<const uint8_t> hashes = data.page_hashes;

  bool is_valid = false;
  if (data.page_hash_version == 1) {
    is_valid = parse_page_hash_table(hashes, ALGORITHMS::SHA_1, /*digest_size=*/20,
                                     indirect_data);
  } else {
    const ALGORITHMS algo = indirect_data.digest_algorithm();
    switch (algo) {
      case ALGORITHMS::SHA_512:
        is_valid =
            parse_page_hash_table(hashes, algo, /*digest_size=*/64, indirect_data);
        break;

      case ALGORITHMS::SHA_384:
        is_valid =
            parse_page_hash_table(hashes, algo, /*digest_size=*/48, indirect_data);
        break;
      default:
        is_valid = parse_page_hash_table(hashes, ALGORITHMS::SHA_256,
                                         /*digest_size=*/32, indirect_data);
        break;
    }
  }

  if (is_valid) {
    return;
  }

  LIEF_INFO("Invalid PE page hash table");
}

bool SignatureParser::parse_page_hash_table(span<const uint8_t> hashes,
                                            ALGORITHMS algorithm,
                                            size_t digest_size,
                                            SpcIndirectData& indirect_data) {
  const size_t entry_size = sizeof(uint32_t) + digest_size;
  if (hashes.size() < 2 * entry_size || hashes.size() % entry_size != 0) {
    return false;
  }

  // The last digest is expected to be zero
  bool last_is_zero = std::all_of(hashes.end() - digest_size, hashes.end(),
                                  [](uint8_t byte) { return byte == 0; });
  if (!last_is_zero) {
    return false;
  }

  SpanStream stream(hashes);

  std::vector<SpcIndirectData::PageHash> entries;
  entries.reserve(hashes.size() / entry_size);

  while (stream) {
    SpcIndirectData::PageHash entry;
    auto offset = stream.read<uint32_t>();
    if (!offset || !stream.read_data(entry.digest, digest_size)) {
      return false;
    }

    // The first entry hashes the PE headers (offset=0), then the offsets **must**
    // increase
    if ((!entries.empty() && *offset <= entries.back().offset) ||
        (entries.empty() && *offset != 0))
    {
      return false;
    }

    entry.offset = *offset;
    entries.push_back(std::move(entry));
  }

  indirect_data.page_hash_algorithm_ = algorithm;
  indirect_data.page_hashes_ = std::move(entries);

  return true;
}

}
