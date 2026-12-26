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
#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

#include "LIEF/PE/Binary.hpp"
#include "LIEF/PE/signature/SpcIndirectData.hpp"
#include "LIEF/compiler_attributes.hpp"
#include "LIEF/errors.hpp"
#include "LIEF/span.hpp"
#include "PE/AuthentiHash.hpp"
#include "hash_stream.hpp"


namespace LIEF::PE {

/// Class that helps to compute the Authenticode page hashes of a PE Binary.
///
/// It processes a `LIEF::PE::Binary` as `Binary::AuthentiHash` does, with the
/// same excluded ranges, but the bytes feed one hash per page instead of the
/// hash of the whole file.
///
/// Reference: `wintrust.dll!ComputePePageHashRecords`
class Binary::PageHashes : private Binary::AuthentiHash {
  public:
  using PageHash = SpcIndirectData::PageHash;

  PageHashes(const Binary& pe LIEF_LIFETIMEBOUND) :
    AuthentiHash(pe) {}

  /// Compute the page hash table, which is empty if the binary is not
  /// consistent.
  std::vector<PageHash> compute(ALGORITHMS algo);

  private:
  static constexpr auto END_OF_FILE = std::numeric_limits<uint64_t>::max();

  ok_error_t hash(uint64_t offset, span<const uint8_t> data) override;

  ok_error_t locate_regions();

  /// Offset at which the page that is being hashed ends
  uint64_t page_end() const {
    if (region == regions.size()) {
      // The bytes that follow the last region are not part of a page.
      return END_OF_FILE;
    }
    return std::min(page_offset + page_size, regions[region]);
  }

  void next_page();

  hashstream::HASH algorithm = hashstream::HASH::SHA256;

  uint64_t page_size = 0;
  uint64_t page_offset = 0;

  std::vector<uint64_t> regions;
  size_t region = 0;

  std::vector<PageHash> pages;
};
}
