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
#include <limits>
#include <utility>

#include "LIEF/PE/EnumToString.hpp"
#include "LIEF/PE/Header.hpp"
#include "LIEF/PE/OptionalHeader.hpp"
#include "LIEF/PE/Section.hpp"
#include "hash_stream.hpp"
#include "logging.hpp"

#include "PE/PageHashes.hpp"

namespace LIEF::PE {

using PageHashes = Binary::PageHashes;

ok_error_t PageHashes::locate_regions() {
  using MACHINE = Header::MACHINE_TYPES;

  // `wintrust.dll!ParsePeImageAndBuildDigestExclusions` only knows the page
  // size of these architectures.
  const bool is_pe32 = pe.type() == PE_TYPE::PE32;
  page_size = 0;
  switch (pe.header().machine()) {
    case MACHINE::I386:
    case MACHINE::CHPE_X86:
    case MACHINE::ARM:
    case MACHINE::THUMB:
    case MACHINE::ARMNT: page_size = is_pe32 ? 0x1000 : 0; break;

    case MACHINE::AMD64:
    case MACHINE::ARM64: page_size = is_pe32 ? 0 : 0x1000; break;

    case MACHINE::IA64: page_size = is_pe32 ? 0 : 0x2000; break;

    default: break;
  }

  if (page_size == 0) {
    LIEF_WARN("Unsupported architecture for the Authenticode page hashes: "
              "{} ({})",
              to_string(pe.header().machine()), is_pe32 ? "PE32" : "PE32+");
    return make_error_code(lief_errors::not_supported);
  }

  const uint32_t alignment = pe.optional_header().section_alignment();
  if (alignment == 0 || alignment % page_size != 0) {
    LIEF_WARN("The section alignment ({:#x}) is not a multiple of the "
              "Authenticode page size ({:#x})",
              alignment, page_size);
    return make_error_code(lief_errors::corrupted);
  }

  if (pe.sections_.size() != pe.header().numberof_sections()) {
    LIEF_WARN("Missing sections to compute the Authenticode page hashes");
    return make_error_code(lief_errors::corrupted);
  }

  // The sections are sorted by their offset (like `wintrust.dll`).
  std::vector<const Section*> sections;
  for (const Section& section : pe.sections()) {
    if (section.sizeof_raw_data() == 0 || section.pointerto_raw_data() == 0) {
      continue;
    }

    const auto pos = std::lower_bound(sections.begin(), sections.end(),
                                      section.pointerto_raw_data(),
                                      [](const Section* lhs, uint32_t offset) {
                                        return lhs->pointerto_raw_data() < offset;
                                      });
    sections.insert(pos, &section);
  }

  regions.clear();
  region = 0;

  if (sections.empty()) {
    regions.push_back(END_OF_FILE);
    return ok();
  }

  for (const Section* section : sections) {
    regions.push_back(section->pointerto_raw_data());
  }

  const Section& last = *sections.back();
  regions.push_back(uint64_t{last.pointerto_raw_data()} + last.sizeof_raw_data());
  return ok();
}

void PageHashes::next_page() {
  // c.f. `wintrust.dll!HashZeroPaddingToAlignment` .
  state.write(page_size - (cursor - page_offset), 0);
  pages.push_back({uint32_t(page_offset), state.raw()});
  state = hashstream::create(algorithm);

  page_offset = cursor;
  while (region < regions.size() && regions[region] <= cursor) {
    ++region;
  }
}

ok_error_t PageHashes::hash(uint64_t offset, span<const uint8_t> data) {
  // `wintrust.dll!ComputePePageHashRecords` passes the bytes of one page at a
  // time to `HashPeRangeOutsideExclusions`.
  do {
    const uint64_t end = page_end();
    const uint64_t count =
        offset < end ? std::min<uint64_t>(data.size(), end - offset) : 0;

    if (!AuthentiHash::hash(offset, data.first(count))) {
      return make_error_code(lief_errors::corrupted);
    }

    offset += count;
    data = data.subspan(count);

    if (cursor == end) {
      next_page();
    }
  } while (!data.empty());
  return ok();
}

std::vector<PageHashes::PageHash> PageHashes::compute(ALGORITHMS algo) {
  const auto hashstream_algo = hash_algo(algo);
  if (!hashstream_algo) {
    LIEF_WARN("Unsupported hash algorithm: {}", to_string(algo));
    return {};
  }

  algorithm = *hashstream_algo;
  state = hashstream::create(algorithm);
  cursor = 0;
  sections_end = 0;
  page_offset = 0;
  pages.clear();
  locate_exclusions();

  if (!locate_regions()) {
    return {};
  }

  // The overlay of an image with raw sections is not part of a page, but
  // `wintrust.dll!ParsePeImageAndBuildDigestExclusions` still checks the
  // certificate table against the end of the file.
  const bool failed = !hash_dos_header() || !hash_nt_headers() ||
                      !hash_sections() || !hash_overlay();

  if (failed) {
    return {};
  }

  if (region < regions.size()) {
    regions.back() = cursor;
    if (page_offset < cursor) {
      next_page();
    }
  }

  const uint64_t end = regions.back();

  // `wintrust.dll` keeps the offsets on 32 bits.
  if (pages.empty() || end > std::numeric_limits<uint32_t>::max()) {
    LIEF_WARN("Invalid Authenticode page hashes range [0, {:#x})", end);
    return {};
  }

  // The last record holds the offset at which the last page ends
  pages.push_back({uint32_t(end),
                   std::vector<uint8_t>(pages.back().digest.size(), 0)});
  return std::move(pages);
}
}
