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
#ifndef LIEF_PE_PKCS9_TSTINFO_H
#define LIEF_PE_PKCS9_TSTINFO_H
#include <memory>
#include <ostream>

#include "LIEF/PE/signature/ContentInfo.hpp"
#include "LIEF/PE/signature/x509.hpp"
#include "LIEF/Visitor.hpp"
#include "LIEF/compiler_attributes.hpp"
#include "LIEF/span.hpp"
#include "LIEF/visibility.h"


namespace LIEF::PE {

/// Interface over the structure described by the OID `1.2.840.113549.1.9.16.1.4`
/// (PKCS #9)
///
/// The internal structure is described in the
/// [RFC #3161](https://tools.ietf.org/html/rfc3161)
///
/// ```text
/// TSTInfo ::= SEQUENCE  {
///  version        INTEGER  { v1(1) },
///  policy         TSAPolicyId,
///  messageImprint MessageImprint,
///  serialNumber   INTEGER,
///  genTime        GeneralizedTime,
///  accuracy       Accuracy                OPTIONAL,
///  ordering       BOOLEAN                 DEFAULT FALSE,
///  nonce          INTEGER                 OPTIONAL,
///  tsa            [0] GeneralName         OPTIONAL,
///  extensions     [1] IMPLICIT Extensions OPTIONAL
/// }
///
/// TSAPolicyId    ::= OBJECT IDENTIFIER
///
/// MessageImprint ::= SEQUENCE {
///   hashAlgorithm  AlgorithmIdentifier,
///   hashedMessage  OCTET STRING
/// }
///
/// Accuracy ::= SEQUENCE {
///   seconds        INTEGER           OPTIONAL,
///   millis     [0] INTEGER  (1..999) OPTIONAL,
///   micros     [1] INTEGER  (1..999) OPTIONAL
/// }
/// ```
class LIEF_API PKCS9TSTInfo : public ContentInfo::Content {
  friend class SignatureParser;

  public:
  static constexpr auto PKCS9_TSTINFO_OBJID = "1.2.840.113549.1.9.16.1.4";
  PKCS9TSTInfo() :
    ContentInfo::Content(PKCS9_TSTINFO_OBJID) {}
  PKCS9TSTInfo(const PKCS9TSTInfo&) = default;
  PKCS9TSTInfo& operator=(const PKCS9TSTInfo&) = default;

  std::unique_ptr<Content> clone() const override {
    return std::unique_ptr<Content>(new PKCS9TSTInfo{*this});
  }

  void print(std::ostream& os) const override;

  /// Version of the structure. It should be `1`
  uint32_t version() const {
    return version_;
  }

  /// Hash algorithm used to compute the message imprint
  ALGORITHMS imprint_algorithm() const {
    return imprint_algorithm_;
  }

  /// Hash of the time-stamped data.
  ///
  /// For an Authenticode timestamp, this is the hash of the
  /// SignerInfo::encrypted_digest of the signer being timestamped.
  span<const uint8_t> message_imprint() const LIEF_LIFETIMEBOUND {
    return message_imprint_;
  }

  /// Raw DER encoding of the `TSTInfo` structure
  span<const uint8_t> encoded_content() const LIEF_LIFETIMEBOUND {
    return encoded_content_;
  }

  /// Time at which the timestamp token was created
  const x509::date_t& generation_time() const LIEF_LIFETIMEBOUND {
    return gen_time_;
  }

  /// Whether the encoded `genTime` contains fractions of seconds
  /// (e.g. `20230222103834.185Z`)
  bool has_fractional_seconds() const {
    return has_fractional_seconds_;
  }

  void accept(Visitor& visitor) const override;

  ~PKCS9TSTInfo() override = default;

  static bool classof(const ContentInfo::Content* content) {
    return content->content_type() == PKCS9_TSTINFO_OBJID;
  }

  private:
  uint32_t version_ = 0;
  ALGORITHMS imprint_algorithm_ = ALGORITHMS::UNKNOWN;
  std::vector<uint8_t> message_imprint_;
  std::vector<uint8_t> encoded_content_;
  x509::date_t gen_time_{};
  bool has_fractional_seconds_ = false;
};
}

#endif
