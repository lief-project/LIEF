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
#ifndef LIEF_PE_SPC_INDIRECT_DATA_H
#define LIEF_PE_SPC_INDIRECT_DATA_H
#include <string_view>
#include <cstdint>
#include <ostream>
#include <string>
#include <vector>

#include "LIEF/compiler_attributes.hpp"
#include "LIEF/span.hpp"
#include "LIEF/visibility.h"

#include "LIEF/PE/signature/ContentInfo.hpp"


namespace LIEF::PE {
class Binary;

class LIEF_API SpcIndirectData : public ContentInfo::Content {
  friend class SignatureParser;

  public:
  /// Entry in the signed PE page hash table.
  struct LIEF_API PageHash {
    /// File offset of the hashed data.
    uint32_t offset = 0;

    /// Digest of the page.
    std::vector<uint8_t> digest;
  };

  static constexpr auto SPC_INDIRECT_DATA_OBJID = "1.3.6.1.4.1.311.2.1.4";

  SpcIndirectData() :
    ContentInfo::Content(SPC_INDIRECT_DATA_OBJID) {}
  SpcIndirectData(const SpcIndirectData&) = default;
  SpcIndirectData& operator=(const SpcIndirectData&) = default;

  std::unique_ptr<Content> clone() const override {
    return std::unique_ptr<Content>(new SpcIndirectData{*this});
  }

  /// Digest used to hash the file
  ///
  /// It should match LIEF::PE::SignerInfo::digest_algorithm
  ALGORITHMS digest_algorithm() const {
    return digest_algorithm_;
  }

  /// PE's authentihash
  ///
  /// @see LIEF::PE::Binary::authentihash
  span<const uint8_t> digest() const LIEF_LIFETIMEBOUND {
    return digest_;
  }

  /// Algorithm of the page hashes
  ALGORITHMS page_hash_algorithm() const {
    return page_hash_algorithm_;
  }

  /// Entries in the signed page hash table.
  ///
  /// The table starts with PE headers and the last entry records the end of the
  /// last hashed section. This is expected to have an (all)zero digest.
  span<const PageHash> page_hashes() const LIEF_LIFETIMEBOUND {
    return page_hashes_;
  }

  /// Check the page hash table against the given PE binary.
  ///
  /// The page hashes are computed like Windows does.
  /// It is then compared to page_hashes() and the function returns
  /// false if the table is missing or if an entry is different.
  ///
  /// For a signature verification, see LIEF::PE::Binary::verify_signature
  bool verify_page_hashes(const Binary& pe) const;

  std::string_view file() const LIEF_LIFETIMEBOUND {
    return file_;
  }

  std::string_view url() const LIEF_LIFETIMEBOUND {
    return url_;
  }

  void print(std::ostream& os) const override;

  void accept(Visitor& visitor) const override;

  LIEF_API friend std::ostream& operator<<(std::ostream& os,
                                           const SpcIndirectData& content) {
    content.print(os);
    return os;
  }

  ~SpcIndirectData() override = default;

  static bool classof(const ContentInfo::Content* content) {
    return content->content_type() == SPC_INDIRECT_DATA_OBJID;
  }

  private:
  std::string file_;
  std::string url_;
  uint8_t flags_ = 0;
  ALGORITHMS digest_algorithm_ = ALGORITHMS::UNKNOWN;
  std::vector<uint8_t> digest_;
  ALGORITHMS page_hash_algorithm_ = ALGORITHMS::UNKNOWN;
  std::vector<PageHash> page_hashes_;
};
}

#endif
