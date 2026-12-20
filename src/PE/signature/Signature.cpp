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
#include <string_view>
#include <algorithm>
#include <array>
#include <iterator>

#include "logging.hpp"

#include "mbedtls_wraps.h"

#include "LIEF/Visitor.hpp"

#include "LIEF/PE/EnumToString.hpp"
#include "LIEF/PE/signature/OIDToString.hpp"
#include "LIEF/PE/signature/Signature.hpp"

#include "LIEF/PE/signature/Attribute.hpp"
#include "LIEF/PE/signature/PKCS9TSTInfo.hpp"
#include "LIEF/PE/signature/RsaInfo.hpp"
#include "LIEF/PE/signature/SpcIndirectData.hpp"
#include "LIEF/PE/signature/attributes.hpp"

#include <mbedtls/private/md5.h>
#include <mbedtls/private/sha1.h>
#include <mbedtls/private/sha256.h>
#include <mbedtls/private/sha512.h>

#include "internal_utils.hpp"

namespace LIEF::PE {

Signature::Signature() = default;
Signature::Signature(const Signature&) = default;
Signature& Signature::operator=(const Signature&) = default;
Signature::~Signature() = default;
Signature::Signature(Signature&&) = default;
Signature& Signature::operator=(Signature&&) = default;


using Flags = Signature::VERIFICATION_FLAGS;

/// Check whether algorithm used by \p signer and \p cert are compatibles
static bool signature_algorithm_matches(const SignerInfo& signer,
                                        const x509& cert) {
  using ALGO = ALGORITHMS;
  using KTy = x509::KEY_TYPES;

  // clang-format off
  static constexpr std::array RSA = {
      std::make_pair(ALGO::MD5,     ALGO::MD5_RSA),
      std::make_pair(ALGO::SHA_1,   ALGO::SHA1_RSA),
      std::make_pair(ALGO::SHA_256, ALGO::SHA_256_RSA),
      std::make_pair(ALGO::SHA_384, ALGO::SHA_384_RSA),
      std::make_pair(ALGO::SHA_512, ALGO::SHA_512_RSA),
  };

  static constexpr std::array EC = {
      std::make_pair(ALGO::SHA_1,   ALGO::SHA1_ECDSA),
      std::make_pair(ALGO::SHA_256, ALGO::SHA_256_ECDSA),
      std::make_pair(ALGO::SHA_384, ALGO::SHA_384_ECDSA),
      std::make_pair(ALGO::SHA_512, ALGO::SHA_512_ECDSA),
  };
  // clang-format on

  const ALGO algorithm = signer.encryption_algorithm();
  const auto pair = std::make_pair(signer.digest_algorithm(), algorithm);

  switch (cert.key_type()) {
    case KTy::RSA:
    {
      if (algorithm == ALGO::RSA) {
        return true;
      }
      return std::find(std::begin(RSA), std::end(RSA), pair) != std::end(RSA);
    }

    case KTy::ECKEY:
    case KTy::ECDSA:
    {
      if (algorithm == ALGO::EC) {
        return true;
      }
      return std::find(std::begin(EC), std::end(EC), pair) != std::end(EC);
    }
    default: return false;
  }
}

/// Verify the authenticated data associated with the given \p signer
static Flags
    verify_authenticated_attributes(const SignerInfo& signer, const x509& cert,
                                    const std::vector<uint8_t>& content_digest,
                                    std::string_view expected_type,
                                    bool require_content_type = true) {
  const span<const uint8_t> raw = signer.raw_auth_data();
  if (raw.empty()) {
    return Flags::CORRUPTED_AUTH_DATA;
  }

  const ContentType* type = nullptr;
  const PKCS9MessageDigest* digest = nullptr;

  for (const Attribute& attr : signer.authenticated_attributes()) {
    if (const auto* content_type = attr.cast<ContentType>()) {
      if (type != nullptr || content_type->oid() != expected_type) {
        return Flags::CORRUPTED_AUTH_DATA;
      }
      type = content_type;
    }

    if (const auto* message_digest = attr.cast<PKCS9MessageDigest>()) {
      if (digest != nullptr) {
        return Flags::CORRUPTED_AUTH_DATA;
      }
      digest = message_digest;
    }
  }

  if (type == nullptr && require_content_type) {
    return Flags::CORRUPTED_AUTH_DATA;
  }

  if (digest == nullptr) {
    return Flags::MISSING_PKCS9_MESSAGE_DIGEST;
  }

  if (!std::equal(digest->digest().begin(), digest->digest().end(),
                  content_digest.begin(), content_digest.end()))
  {
    return Flags::BAD_DIGEST;
  }

  // CMS signs the SET OF encoding of SignedAttributes.
  std::vector<uint8_t> encoded_set = as_vector(raw);
  encoded_set.front() = 0x31;

  const std::vector<uint8_t> hash =
      Signature::hash(encoded_set, signer.digest_algorithm());

  if (hash.empty()) {
    return Flags::BAD_SIGNATURE;
  }

  if (!cert.check_signature(hash, signer.encrypted_digest(),
                            signer.digest_algorithm()))
  {
    return Flags::BAD_SIGNATURE;
  }

  return Flags::OK;
}

inline bool within_validity(const x509& cert, const x509::date_t& time,
                            bool fractional) {
  if (time < cert.valid_from()) {
    return false;
  }

  const x509::date_t not_after = cert.valid_to();
  if (fractional) {
    return time < not_after;
  }

  return time <= not_after;
}

// wintrust.dll accepts either usage, or one of these certificates that
// predate the extension.
bool is_timestamp_certificate(const x509& cert) {
  static constexpr std::array TIMESTAMP_USAGES = {
      "1.3.6.1.5.5.7.3.8",
      "1.3.6.1.4.1.311.10.3.2",
  };

  using sha1_t = std::array<uint8_t, 20>;
  static constexpr std::array LEGACY_TIMESTAMP_CERTIFICATES = {
      sha1_t{0x38, 0x73, 0xb6, 0x99, 0xf3, 0x5b, 0x9c, 0xcc, 0x36, 0x62,
             0xb6, 0x48, 0x3a, 0x96, 0xbd, 0x6e, 0xec, 0x97, 0xcf, 0xb7},
      sha1_t{0x9a, 0x3f, 0xf0, 0x5b, 0x42, 0x88, 0x52, 0x64, 0x84, 0xa9,
             0xfc, 0xb8, 0xbc, 0x14, 0x7d, 0x53, 0xe1, 0x5a, 0x43, 0xbb},
      sha1_t{0xa5, 0x9e, 0xf7, 0x72, 0xf5, 0x86, 0xc6, 0x30, 0xba, 0x19,
             0x0f, 0x33, 0x04, 0x14, 0x7c, 0x03, 0x47, 0xba, 0xc1, 0x2e},
      sha1_t{0x7e, 0xef, 0x4e, 0x81, 0x27, 0x7c, 0x46, 0x9f, 0xcd, 0x2c,
             0x71, 0xc8, 0x26, 0x01, 0xac, 0x8b, 0x80, 0x88, 0x16, 0xbf},
  };

  const std::vector<oid_t> usages = cert.ext_key_usage();
  if (std::find_first_of(usages.begin(), usages.end(),
                         std::begin(TIMESTAMP_USAGES),
                         std::end(TIMESTAMP_USAGES)) != usages.end())
  {
    return true;
  }

  const std::vector<uint8_t> sha1 = Signature::hash(cert.raw(), ALGORITHMS::SHA_1);
  return std::any_of(std::begin(LEGACY_TIMESTAMP_CERTIFICATES),
                     std::end(LEGACY_TIMESTAMP_CERTIFICATES),
                     [&sha1](const sha1_t& legacy) {
                       return std::equal(legacy.begin(), legacy.end(),
                                         sha1.begin(), sha1.end());
                     });
}


static bool timestamp_time_is_valid(const x509::date_t& time, bool fractional,
                                    const x509& signer,
                                    const x509& timestamp_signer) {
  if (!is_timestamp_certificate(timestamp_signer) || x509::time_is_future(time)) {
    return false;
  }

  return within_validity(signer, time, fractional) &&
         within_validity(timestamp_signer, time, fractional);
}

static bool check_pkcs9_countersignature(const SignerInfo& signer,
                                         const x509& cert,
                                         const PKCS9CounterSignature& timestamp) {
  const SignerInfo& tsa = timestamp.signer();
  const x509* tsa_cert = tsa.cert();

  if (tsa_cert == nullptr || !signature_algorithm_matches(tsa, *tsa_cert)) {
    return false;
  }

  const PKCS9SigningTime* signing_time = nullptr;
  for (const Attribute& attr : tsa.authenticated_attributes()) {
    if (const auto* time = attr.cast<PKCS9SigningTime>()) {
      if (signing_time != nullptr) {
        return false;
      }
      signing_time = time;
    }
  }

  if (signing_time == nullptr) {
    return false;
  }

  const bool ts_valid =
      timestamp_time_is_valid(signing_time->time(), /*fractional=*/false, cert,
                              *tsa_cert);

  if (!ts_valid) {
    return false;
  }

  const std::vector<uint8_t> digest =
      Signature::hash(signer.encrypted_digest(), tsa.digest_algorithm());

  if (digest.empty()) {
    return false;
  }

  static constexpr auto PKCS7_DATA = "1.2.840.113549.1.7.1";
  const Flags F =
      verify_authenticated_attributes(tsa, *tsa_cert, digest, PKCS7_DATA,
                                      /*require_content_type=*/false);
  return F == Flags::OK;
}


std::vector<uint8_t> Signature::hash(const uint8_t* buffer, size_t size,
                                     ALGORITHMS algo) {
  switch (algo) {

    case ALGORITHMS::SHA_512:
    {
      std::vector<uint8_t> out(64);
      int ret = mbedtls_sha512(buffer, size, out.data(), /* is384 */ 0);
      if (ret != 0) {
        LIEF_ERR("Hashing {} bytes with SHA-512 failed (ret: {:#x})", size, ret);
        return {};
      }
      return out;
    }

    case ALGORITHMS::SHA_384:
    {
      std::vector<uint8_t> out(64);
      int ret = mbedtls_sha512(buffer, size, out.data(), /* is384 */ 1);
      if (ret != 0) {
        LIEF_ERR("Hashing {} bytes with SHA-384 failed (ret: {:#x})", size, ret);
        return {};
      }
      out.resize(48);
      return out;
    }

    case ALGORITHMS::SHA_256:
    {
      std::vector<uint8_t> out(32);
      int ret = mbedtls_sha256(buffer, size, out.data(), /* is224 */ 0);
      if (ret != 0) {
        LIEF_ERR("Hashing {} bytes with SHA-256 failed (ret: {:#x})", size, ret);
        return {};
      }
      return out;
    }

    case ALGORITHMS::SHA_1:
    {
      std::vector<uint8_t> out(20);
      int ret = mbedtls_sha1(buffer, size, out.data());
      if (ret != 0) {
        LIEF_ERR("Hashing {} bytes with SHA-1 failed (ret: {:#x})", size, ret);
        return {};
      }
      return out;
    }

    case ALGORITHMS::MD5:
    {
      std::vector<uint8_t> out(16);
      int ret = mbedtls_md5(buffer, size, out.data());
      if (ret != 0) {
        LIEF_ERR("Hashing {} bytes with MD5 failed (ret: {:#x})", size, ret);
        return {};
      }
      return out;
    }

    default:
    {
      LIEF_ERR("Unsupported hash algorithm {}", to_string(algo));
    }
  }
  return {};
}

Signature::VERIFICATION_FLAGS Signature::check(VERIFICATION_CHECKS checks) const {
  // According to the Authenticode documentation,
  // *SignerInfos contains one SignerInfo structure*
  const size_t nb_signers = signers_.size();
  VERIFICATION_FLAGS flags = VERIFICATION_FLAGS::OK;
  if (nb_signers == 0) {
    LIEF_WARN("No signer associated with the signature");
    return flags | VERIFICATION_FLAGS::INVALID_SIGNER;
  }

  if (nb_signers > 1) {
    LIEF_WARN("More than one signer ({:d} signers)", nb_signers);
    return flags | VERIFICATION_FLAGS::INVALID_SIGNER;
  }
  const SignerInfo& signer = signers_.back();

  if (!SpcIndirectData::classof(&content_info_.value())) {
    LIEF_WARN("ContentInfo type is not SpcIndirectData");
    return flags | VERIFICATION_FLAGS::CORRUPTED_CONTENT_INFO;
  }
  const auto& spc_indirect_data =
      static_cast<const SpcIndirectData&>(content_info_.value());

  // Check that Signature.digest_algorithm matches:
  // - SignerInfo.digest_algorithm
  // - ContentInfo.digest_algorithm

  if (digest_algorithm_ == ALGORITHMS::UNKNOWN) {
    LIEF_WARN("Unsupported digest algorithm");
    return flags | VERIFICATION_FLAGS::UNSUPPORTED_ALGORITHM;
  }

  if (digest_algorithm_ != spc_indirect_data.digest_algorithm()) {
    LIEF_WARN("Digest algorithm is different from ContentInfo");
    return flags | VERIFICATION_FLAGS::INCONSISTENT_DIGEST_ALGORITHM;
  }

  if (digest_algorithm_ != signer.digest_algorithm()) {
    LIEF_WARN("Digest algorithm is different from Signer");
    return flags | VERIFICATION_FLAGS::INCONSISTENT_DIGEST_ALGORITHM;
  }

  const ALGORITHMS digest_algo = spc_indirect_data.digest_algorithm();

  if (signer.cert() == nullptr) {
    LIEF_WARN("Failed to find certificate for issuer {}", signer.issuer());
    return flags | VERIFICATION_FLAGS::CERT_NOT_FOUND;
  }

  const x509& cert = *signer.cert();

  if (!signature_algorithm_matches(signer, cert)) {
    LIEF_WARN("Signature algorithm {} does not match the signer digest or key",
              to_string(signer.encryption_algorithm()));
    return VERIFICATION_FLAGS::UNSUPPORTED_ALGORITHM;
  }

  const bool content_info_valid =
      content_info_start_ < content_info_end_ &&
      content_info_end_ <= original_raw_signature_.size();

  if (!content_info_valid) {
    return VERIFICATION_FLAGS::CORRUPTED_CONTENT_INFO;
  }

  const std::vector<uint8_t> content_digest =
      hash(original_raw_signature_.data() + content_info_start_,
           content_info_end_ - content_info_start_, digest_algo);

  if (content_digest.empty()) {
    return VERIFICATION_FLAGS::UNSUPPORTED_ALGORITHM;
  }

  if (!signer.raw_auth_data().empty()) {
    Flags attr_result =
        verify_authenticated_attributes(signer, cert, content_digest,
                                        SpcIndirectData::SPC_INDIRECT_DATA_OBJID);

    if (attr_result != VERIFICATION_FLAGS::OK) {
      return attr_result;
    }
  } else if (!cert.check_signature(content_digest, signer.encrypted_digest(),
                                   digest_algo))
  {
    return VERIFICATION_FLAGS::BAD_SIGNATURE;
  }

  if (is_true(checks & VERIFICATION_CHECKS::SKIP_CERT_TIME)) {
    return VERIFICATION_FLAGS::OK;
  }

  if (x509::time_is_future(cert.valid_from())) {
    return VERIFICATION_FLAGS::CERT_FUTURE;
  }

  if (!x509::time_is_past(cert.valid_to())) {
    return VERIFICATION_FLAGS::OK;
  }

  if (is_true(checks & VERIFICATION_CHECKS::LIFETIME_SIGNING)) {
    return VERIFICATION_FLAGS::CERT_EXPIRED;
  }

  for (const Attribute& attr : signer.unauthenticated_attributes()) {
    if (const auto* counter = attr.cast<PKCS9CounterSignature>()) {
      if (check_pkcs9_countersignature(signer, cert, *counter)) {
        return VERIFICATION_FLAGS::OK;
      }
    }

    const auto* counter = attr.cast<MsCounterSign>();
    if (counter == nullptr) {
      continue;
    }

    const auto* info = counter->content_info().value().cast<PKCS9TSTInfo>();
    const auto ts_signers = counter->signers();
    if (info == nullptr || ts_signers.size() != 1) {
      continue;
    }

    const SignerInfo& tsa = *ts_signers.begin();
    const x509* tsa_cert = tsa.cert();
    if (tsa_cert == nullptr) {
      continue;
    }

    if (tsa.digest_algorithm() != counter->digest_algorithm()) {
      continue;
    }

    if (!signature_algorithm_matches(tsa, *tsa_cert)) {
      continue;
    }

    if (!timestamp_time_is_valid(info->generation_time(),
                                 info->has_fractional_seconds(), cert, *tsa_cert))
    {
      continue;
    }

    const std::vector<uint8_t> imprint =
        hash(signer.encrypted_digest(), info->imprint_algorithm());

    if (imprint.empty() || imprint != as_vector(info->message_imprint())) {
      continue;
    }

    if (const std::vector<uint8_t> digest =
            hash(info->encoded_content(), tsa.digest_algorithm());
        !digest.empty())
    {
      Flags F = verify_authenticated_attributes(tsa, *tsa_cert, digest,
                                                PKCS9TSTInfo::PKCS9_TSTINFO_OBJID);
      if (F == VERIFICATION_FLAGS::OK) {
        return F;
      }
    }
  }
  return VERIFICATION_FLAGS::CERT_EXPIRED;
}


const x509* Signature::find_crt(const std::vector<uint8_t>& serialno) const {
  auto it_cert = std::find_if(certificates_.begin(), certificates_.end(),
                              [&serialno](const x509& cert) {
                                return cert.serial_number() == serialno;
                              });
  if (it_cert == certificates_.end()) {
    return nullptr;
  }
  return &(*it_cert);
}


const x509* Signature::find_crt_subject(std::string_view subject) const {
  auto it_cert = std::find_if(certificates_.begin(), certificates_.end(),
                              [&subject](const x509& cert) {
                                return cert.subject() == subject;
                              });
  if (it_cert == certificates_.end()) {
    return nullptr;
  }
  return &(*it_cert);
}

const x509*
    Signature::find_crt_subject(std::string_view subject,
                                const std::vector<uint8_t>& serialno) const {
  auto it_cert = std::find_if(certificates_.begin(), certificates_.end(),
                              [&subject, &serialno](const x509& cert) {
                                return cert.subject() == subject &&
                                       cert.serial_number() == serialno;
                              });
  if (it_cert == certificates_.end()) {
    return nullptr;
  }
  return &(*it_cert);
}

const x509* Signature::find_crt_issuer(std::string_view issuer) const {
  auto it_cert = std::find_if(certificates_.begin(), certificates_.end(),
                              [&issuer](const x509& cert) {
                                return cert.issuer() == issuer;
                              });
  if (it_cert == certificates_.end()) {
    return nullptr;
  }
  return &(*it_cert);
}

const x509*
    Signature::find_crt_issuer(std::string_view issuer,
                               const std::vector<uint8_t>& serialno) const {
  auto it_cert = std::find_if(certificates_.begin(), certificates_.end(),
                              [&issuer, &serialno](const x509& cert) {
                                return cert.issuer() == issuer &&
                                       cert.serial_number() == serialno;
                              });
  if (it_cert == certificates_.end()) {
    return nullptr;
  }
  return &(*it_cert);
}

void Signature::accept(Visitor& visitor) const {
  visitor.visit(*this);
}

inline void print_attr(SignerInfo::it_const_attributes_t& attrs,
                       std::ostream& os) {
  for (const Attribute& attr : attrs) {
    std::string suffix;
    switch (attr.type()) {
      case Attribute::TYPE::CONTENT_TYPE:
      {
        const auto& ct = static_cast<const ContentType&>(attr);
        suffix = ct.oid() + " (" + oid_to_string(ct.oid()) + ")";
        break;
      }

      case Attribute::TYPE::MS_SPC_STATEMENT_TYPE:
      {
        const auto& ct = static_cast<const MsSpcStatementType&>(attr);
        suffix = ct.oid() + " (" + oid_to_string(ct.oid()) + ")";
        break;
      }

      case Attribute::TYPE::SPC_SP_OPUS_INFO:
      {
        const auto& ct = static_cast<const SpcSpOpusInfo&>(attr);
        if (!ct.program_name().empty()) {
          suffix = ct.program_name();
        }
        if (!ct.more_info().empty()) {
          if (!suffix.empty()) {
            suffix += " - ";
          }
          suffix += ct.more_info();
        }
        break;
      }

      case Attribute::TYPE::PKCS9_MESSAGE_DIGEST:
      {
        const auto& ct = static_cast<const PKCS9MessageDigest&>(attr);
        suffix = hex_dump(ct.digest()).substr(0, 41) + "...";
        break;
      }

      case Attribute::TYPE::MS_SPC_NESTED_SIGN:
      {
        const auto& nested_attr = static_cast<const MsSpcNestedSignature&>(attr);
        const Signature& ct = nested_attr.sig();
        auto signers = ct.signers();
        auto crts = ct.certificates();
        if (!signers.empty()) {
          suffix = signers[0].issuer();
        } else if (!crts.empty()) {
          suffix = crts[0].issuer();
        }
        break;
      }

      case Attribute::TYPE::GENERIC_TYPE:
      {
        const auto& ct = static_cast<const GenericType&>(attr);
        suffix = ct.oid();
        break;
      }

      case Attribute::TYPE::PKCS9_AT_SEQUENCE_NUMBER:
      {
        const auto& ct = static_cast<const PKCS9AtSequenceNumber&>(attr);
        suffix = std::to_string(ct.number());
        break;
      }

      case Attribute::TYPE::PKCS9_COUNTER_SIGNATURE:
      {
        const auto& ct = static_cast<const PKCS9CounterSignature&>(attr);
        const SignerInfo& signer = ct.signer();
        suffix = signer.issuer();
        break;
      }

      case Attribute::TYPE::PKCS9_SIGNING_TIME:
      {
        const auto& ct = static_cast<const PKCS9SigningTime&>(attr);
        const PKCS9SigningTime::time_t time = ct.time();
        suffix = fmt::format("{}/{}/{} - {}:{}:{}", time[0], time[1], time[2],
                             time[3], time[4], time[5]);
        break;
      }

      default:
      {
      }
    }
    os << fmt::format("  {}: {}\n", to_string(attr.type()), suffix);
  }
}

std::ostream& operator<<(std::ostream& os, const Signature& signature) {
  const ContentInfo& cinfo = signature.content_info();
  os << fmt::format("Version:             {:d}\n", signature.version());
  os << fmt::format("Digest Algorithm:    {}\n",
                    to_string(signature.digest_algorithm()));
  if (const auto* spc_indirect_data = cinfo.value().cast<SpcIndirectData>()) {
    os << fmt::format("Content Info Digest: {}\n",
                      hex_dump(spc_indirect_data->digest()));
    if (!spc_indirect_data->file().empty()) {
      os << fmt::format("Content Info File:   {}\n", spc_indirect_data->file());
    }
  }

  Signature::it_const_crt certs = signature.certificates();
  os << fmt::format("#{:d} certificate(s):\n", certs.size());
  for (const x509& crt : certs) {
    std::string key_info;
    switch (crt.key_type()) {
      case x509::KEY_TYPES::RSA:
      case x509::KEY_TYPES::RSA_ALT:
      case x509::KEY_TYPES::RSASSA_PSS:
      {
        std::unique_ptr<RsaInfo> rsa = crt.rsa_info();
        key_info = rsa != nullptr ? fmt::format("RSA-{}", rsa->key_size()) : "RSA";
        break;
      }
      case x509::KEY_TYPES::ECKEY:
      case x509::KEY_TYPES::ECKEY_DH:
      case x509::KEY_TYPES::ECDSA: key_info = "EC"; break;
      default: break;
    }
    if (key_info.empty()) {
      os << fmt::format("  - {}\n", crt.issuer());
    } else {
      os << fmt::format("  - {} ({})\n", crt.issuer(), key_info);
    }
  }

  Signature::it_const_signers_t signers = signature.signers();
  os << fmt::format("#{:d} signer(s):\n", signers.size());
  for (const SignerInfo& signer : signers) {
    os << fmt::format("Issuer:       {}\n", signer.issuer());
    os << fmt::format("Digest:       {}\n", to_string(signer.digest_algorithm()));
    os << fmt::format("Encryption:   {}\n",
                      to_string(signer.encryption_algorithm()));
    os << fmt::format("Encrypted DG: {} ...\n",
                      hex_dump(signer.encrypted_digest()).substr(0, 41));
    SignerInfo::it_const_attributes_t auth_attr =
        signer.authenticated_attributes();
    if (!auth_attr.empty()) {
      os << fmt::format("#{:d} authenticated attributes:\n", auth_attr.size());
      print_attr(auth_attr, os);
    }

    SignerInfo::it_const_attributes_t unauth_attr =
        signer.unauthenticated_attributes();
    if (!unauth_attr.empty()) {
      os << fmt::format("#{:d} un-authenticated attributes:\n",
                        unauth_attr.size());
      print_attr(unauth_attr, os);
    }
  }
  return os;
}


}
