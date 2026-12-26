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
#include <cstdint>
#include <optional>
#include <vector>

#include "LIEF/PE/Binary.hpp"
#include "LIEF/compiler_attributes.hpp"
#include "LIEF/errors.hpp"
#include "LIEF/span.hpp"
#include "PE/Structures.hpp"
#include "hash_stream.hpp"


namespace LIEF::PE {
/// Class that helps to compute the Authenticode hash of a PE Binary.
///
/// Like `wintrust.dll or ci.dll` do, this class processes a `LIEF::PE::Binary`
/// following the PE Subject Interface Package (SIP) like Windows does with its
/// own representation.
///
/// Reference: `wintrust.dll!HashPeImageExcludingSignatureRanges`
/// Impl: `wintrust.dll, ci.dll, ntoskrnl.exe`
class Binary::AuthentiHash {
  public:
  AuthentiHash(const Binary& pe LIEF_LIFETIMEBOUND) :
    pe(pe) {}

  virtual ~AuthentiHash() = default;

  std::vector<uint8_t> compute(ALGORITHMS algo);

  protected:
  struct range_t {
    uint64_t offset = 0;
    uint64_t size = 0;

    uint64_t end() const {
      return offset + size;
    }

    bool contains(uint64_t pos) const {
      return offset <= pos && pos < end();
    }
  };

  static std::optional<hashstream::HASH> hash_algo(ALGORITHMS algo);

  virtual ok_error_t hash(uint64_t offset, span<const uint8_t> data);

  ok_error_t hash_dos_header() {
    vector_iostream ios;
    pe.dos_header().serialize(ios);

    if (!hash(0, ios.raw()) || !hash(ios.size(), pe.dos_stub())) {
      return make_error_code(lief_errors::corrupted);
    }
    return ok();
  }

  ok_error_t hash_nt_headers();
  ok_error_t hash_sections();
  ok_error_t hash_overlay();

  void locate_exclusions();
  ok_error_t locate_certificate_table(span<const uint8_t> data);

  const Binary& pe;
  hashstream state;

  uint64_t cursor = 0;
  uint64_t sections_end = 0;

  // Range that is excluded by the AuthentiHash
  struct {
    range_t checksum;
    range_t certificate_directory;
    range_t certificate_table;
  } exclusion;

  details::pe_data_directory certificate_directory_entry{};
};
}
