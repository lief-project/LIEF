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
#include <cstddef>
#include <optional>

#include "LIEF/PE/DataDirectory.hpp"
#include "LIEF/PE/DosHeader.hpp"
#include "LIEF/PE/EnumToString.hpp"
#include "LIEF/PE/Header.hpp"
#include "LIEF/PE/OptionalHeader.hpp"
#include "LIEF/PE/Section.hpp"
#include "LIEF/iostream.hpp"
#include "LIEF/utils.hpp"
#include "hash_stream.hpp"
#include "internal_utils.hpp"
#include "logging.hpp"

#include "PE/AuthentiHash.hpp"

namespace LIEF::PE {

using AuthentiHash = Binary::AuthentiHash;

std::optional<hashstream::HASH> AuthentiHash::hash_algo(ALGORITHMS A) {
  switch (A) {
    default: return std::nullopt;
    case ALGORITHMS::MD5: return hashstream::HASH::MD5;
    case ALGORITHMS::SHA_1: return hashstream::HASH::SHA1;
    case ALGORITHMS::SHA_256: return hashstream::HASH::SHA256;
    case ALGORITHMS::SHA_384: return hashstream::HASH::SHA384;
    case ALGORITHMS::SHA_512: return hashstream::HASH::SHA512;
  }
}

void AuthentiHash::locate_exclusions() {
  static constexpr auto CERTIFICATE_INDEX =
      size_t(DataDirectory::TYPES::CERTIFICATE_TABLE);

  static_assert(offsetof(details::pe32_optional_header, CheckSum) ==
                offsetof(details::pe64_optional_header, CheckSum));

  // `wintrust.dll!ParsePeImageAndBuildDigestExclusions` and
  // `ci.dll!CiParsePeImageForHashing` exclude CheckSum and the directory of the
  // certificate table at fixed offsets from the PE signature: +0x58, +0x98 or
  // +0xa8.
  //
  // These hardcoded offsets prevent `SizeOfOptionalHeader/NumberOfRvaAndSizes`
  // from lying about the data directories.
  const uint64_t optional_header =
      uint64_t{pe.dos_header().addressof_new_exeheader()} +
      sizeof(details::pe_header);

  const size_t sizeof_optional_header = pe.type() == PE_TYPE::PE32 ?
                                            sizeof(details::pe32_optional_header) :
                                            sizeof(details::pe64_optional_header);

  exclusion.checksum = {
      optional_header + offsetof(details::pe32_optional_header, CheckSum),
      sizeof(uint32_t),
  };

  exclusion.certificate_directory = {
      optional_header + sizeof_optional_header +
          CERTIFICATE_INDEX * sizeof(details::pe_data_directory),
      sizeof(details::pe_data_directory),
  };

  exclusion.certificate_table = {};
}

ok_error_t AuthentiHash::locate_certificate_table(span<const uint8_t> data) {
  const range_t& directory = exclusion.certificate_directory;
  const uint64_t begin = std::max(cursor, directory.offset);
  const uint64_t end = std::min(cursor + data.size(), directory.end());
  if (begin >= end) {
    return ok();
  }

  auto* entry = reinterpret_cast<uint8_t*>(&certificate_directory_entry);
  std::copy_n(data.data() + (begin - cursor), end - begin,
              entry + (begin - directory.offset));
  if (end < directory.end()) {
    return ok();
  }

  const auto [offset, size] = certificate_directory_entry;
  if (offset == 0 || size == 0) {
    return ok();
  }

  exclusion.certificate_table = {offset, size};
  if (offset < cursor) {
    LIEF_WARN("Invalid Authenticode certificate table range [{:#x}, {:#x})",
              offset, exclusion.certificate_table.end());
    return make_error_code(lief_errors::corrupted);
  }
  return ok();
}

ok_error_t AuthentiHash::hash(uint64_t offset, span<const uint8_t> data) {
  if (offset > cursor) {
    LIEF_WARN("Unavailable Authenticode bytes at [{:#x}, {:#x})", cursor, offset);
    return make_error_code(lief_errors::corrupted);
  }

  // Bytes that are already hashed, as the ones that two sections share
  const uint64_t known = cursor - offset;
  if (known >= data.size()) {
    return ok();
  }

  data = data.subspan(known);

  // The certificate table _could_ start in this chunk, even before its directory.
  if (!locate_certificate_table(data)) {
    return make_error_code(lief_errors::corrupted);
  }

  // `wintrust.dll!HashPeImageExcludingSignatureRanges` passes the whole file
  // to `HashPeRangeOutsideExclusions`, which skips the excluded ranges.
  const auto excluded_ranges = {&exclusion.checksum,
                                &exclusion.certificate_directory,
                                &exclusion.certificate_table};
  while (!data.empty()) {
    uint64_t count = data.size();
    bool is_excluded = false;
    for (const range_t* range : excluded_ranges) {
      if (range->contains(cursor)) {
        is_excluded = true;
        count = std::min(count, range->end() - cursor);
        break;
      }

      if (cursor < range->offset) {
        count = std::min(count, range->offset - cursor);
      }
    }

    if (!is_excluded) {
      state.write(data.first(count));
    }

    data = data.subspan(count);
    cursor += count;
  }
  return ok();
}

ok_error_t AuthentiHash::hash_nt_headers() {
  const Header& hdr = pe.header();

  vector_iostream ios;
  hdr.serialize(ios, hdr.numberof_sections());
  pe.optional_header().serialize(pe.type(), ios);
  for (const DataDirectory& dir : pe.data_directories()) {
    dir.serialize(ios);
  }

  ios.write(pe.optional_header_padding());

  const span<const uint8_t> raw = ios.raw();
  const uint64_t size =
      sizeof(details::pe_header) + uint64_t{hdr.sizeof_optional_header()};

  return hash(pe.dos_header().addressof_new_exeheader(),
              raw.first(std::min<size_t>(raw.size(), size)));
}

ok_error_t AuthentiHash::hash_sections() {
  const uint64_t table_offset =
      uint64_t{pe.dos_header().addressof_new_exeheader()} +
      sizeof(details::pe_header) + pe.header().sizeof_optional_header();

  vector_iostream ios;
  for (const Section& section : pe.sections()) {
    section.serialize(ios);
  }

  if (!hash(table_offset, ios.raw())) {
    return make_error_code(lief_errors::corrupted);
  }

  sections_end = table_offset + ios.size();

  std::vector<const Section*> sections;
  sections.reserve(pe.sections_.size());

  for (const Section& section : pe.sections()) {
    // According to `wintrust.dll!ParsePeImageAndBuildDigestExclusions` and
    // `ci.dll!CiParsePeImageForHashing` reject a section which points
    // before the end of the section table
    const uint32_t offset = section.pointerto_raw_data();
    if (offset != 0 && offset < sections_end) {
      LIEF_WARN("Invalid Authenticode section offset {:#x}: the section table "
                "ends at {:#x}",
                offset, sections_end);
      return make_error_code(lief_errors::corrupted);
    }

    if (section.sizeof_raw_data() > 0) {
      sections.push_back(&section);
    }
  }

  // The Authenticode hash the content of the section sorted by their offset

  // NOLINTNEXTLINE
  std::stable_sort(sections.begin(), sections.end(),
                   [](const Section* lhs, const Section* rhs) {
                     return lhs->pointerto_raw_data() < rhs->pointerto_raw_data();
                   });

  // The (padding) bytes between the section table and the first section.
  span<const uint8_t> header_padding = pe.section_offset_padding_;
  const auto first_section =
      std::find_if(sections.begin(), sections.end(),
                   [](const Section* sec) { return sec->offset() > 0; });

  if (first_section != sections.end()) {
    const uint64_t first_offset = (*first_section)->offset();
    const uint64_t gap =
        first_offset > sections_end ? first_offset - sections_end : 0;

    header_padding = header_padding.first(
        size_t(std::min<uint64_t>(header_padding.size(), gap))
    );
  }

  if (!hash(sections_end, header_padding)) {
    return make_error_code(lief_errors::corrupted);
  }

  for (const Section* sec : sections) {
    const span<const uint8_t> content = sec->content();
    const span<const uint8_t> pad = sec->padding();
    LIEF_DEBUG("Authentihash:  Append section {:<8}: [{:#06x}, {:#06x}] + "
               "[{:#06x}] = [{:#06x}, {:#06x}]",
               sec->name(), sec->offset(), sec->offset() + content.size(),
               pad.size(), sec->offset(),
               sec->offset() + content.size() + pad.size());

    // `ci.dll!CiParsePeImageForHashing` checks against EOF.
    sections_end = std::max(sections_end, sec->offset() + sec->sizeof_raw_data());

    if (!hash(sec->offset(), content) ||
        !hash(sec->offset() + content.size(), pad))
    {
      return make_error_code(lief_errors::corrupted);
    }
  }

  if (cursor < sections_end) {
    LIEF_WARN("Unavailable Authenticode bytes at [{:#x}, {:#x})", cursor,
              sections_end);
    return make_error_code(lief_errors::corrupted);
  }
  return ok();
}

ok_error_t AuthentiHash::hash_overlay() {
  const span<const uint8_t> overlay = pe.overlay();
  if (!overlay.empty()) {
    if (pe.overlay_offset() != cursor) {
      LIEF_WARN("Inconsistent Authenticode overlay offset");
      return make_error_code(lief_errors::corrupted);
    }

    if (!hash(cursor, overlay)) {
      return make_error_code(lief_errors::corrupted);
    }
  }

  const range_t& table = exclusion.certificate_table;
  if (table.size == 0) {
    return ok();
  }

  // `wintrust.dll!ParsePeImageAndBuildDigestExclusions` and
  // `ci.dll!CiParsePeImageForHashing` require:
  //
  // 1. the certificate table to start on a 4-byte boundary
  // 2. (1.) at or beyond SizeOfHeaders
  // 3. (2.) at or beyond the end of the sections
  // 4. (3.) at or beyond the end with the file.
  if (table.offset % 4 != 0 || table.offset < sections_end ||
      table.offset < pe.optional_header().sizeof_headers() ||
      table.end() != cursor)
  {
    LIEF_WARN("Invalid Authenticode certificate table range [{:#x}, {:#x})",
              table.offset, table.end());
    return make_error_code(lief_errors::corrupted);
  }
  return ok();
}

std::vector<uint8_t> AuthentiHash::compute(ALGORITHMS algo) {
  // Compute the authentihash following the 'SIP' logic:
  // - `crypt32.dll!CryptSIPVerifyIndirectData`,
  // - `wintrust.dll!ComputePeSipImageDigest`
  // - `ntoskrnl.exe!SeValidateImageData -> ci.dll`
  auto hashstream_algo = hash_algo(algo);
  if (!hashstream_algo) {
    LIEF_WARN("Unsupported hash algorithm: {}", to_string(algo));
    return {};
  }

  state = hashstream::create(*hashstream_algo);
  cursor = 0;
  sections_end = 0;
  locate_exclusions();

  const bool failed = !hash_dos_header() || !hash_nt_headers() ||
                      !hash_sections() || !hash_overlay();

  if (failed) {
    return {};
  }

  // `wintrust.dll!DigestPeImageAndAlign -> HashZeroPaddingToAlignment`
  // to align the full file size, including the certificate table, to 8 bytes.
  state.write(align(cursor, 8) - cursor, 0);

  std::vector<uint8_t> digest = state.raw();
  LIEF_DEBUG("{}", hex_dump(digest));
  return digest;
}
}
