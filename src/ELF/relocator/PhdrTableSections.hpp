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
#include <optional>

#include "LIEF/ELF/Binary.hpp"

#include "ELF/Structures.hpp"

namespace LIEF::ELF::details {

class PhdrTableSections {
  public:
  PhdrTableSections() = delete;
  PhdrTableSections(Binary& elf) :
    elf_(elf),
    phdr_offset_(elf_.header().program_headers_offset()),
    phdr_size_(elf_.type() == Header::CLASS::ELF32 ?
                   sizeof(details::ELF32::Elf_Phdr) :
                   sizeof(details::ELF64::Elf_Phdr)),
    phdr_end_(phdr_offset_ + phdr_size_ * elf_.segments_.size()) {}

  Segment* first_load(uint64_t* alignment);
  Segment* second_load(Segment& first);
  bool can_shift_segments(const Segment& first, uint64_t used_padding) const;

  uint64_t phdr_offset() const {
    return phdr_offset_;
  }

  uint64_t phdr_size() const {
    return phdr_size_;
  }

  uint64_t phdr_end() const {
    return phdr_end_;
  }

  bool check_relocation(const Relocation& R, uint64_t va_start,
                        uint64_t va_end) const;

  bool check_relocations(uint64_t va_start, uint64_t va_end) const {
    for (const Relocation& R : elf_.relocations()) {
      if (!check_relocation(R, va_start, va_end)) {
        return false;
      }
    }
    return true;
  }

  ok_error_t padding_can_be_used(Segment& first_load, uint64_t end,
                                 uint64_t used_padding) const;

  // check if the section associated with the first LOAD segment has a correct
  // layout for this relocation
  std::optional<std::vector<Section*>>
      sections_to_move(Segment& first_load, uint64_t va_start, uint64_t va_end,
                       uint64_t base, uint64_t end, uint64_t* alignment);

  std::optional<std::vector<DynamicEntry*>> dt_entries(uint64_t va_start,
                                                       uint64_t va_end);

  bool can_move(const Section& S) const;

  ok_error_t insert_page(uint64_t size, uint64_t end);
  ok_error_t shift(uint64_t delta, uint64_t end, uint64_t va_start,
                   uint64_t va_end, span<Section*> moved_sections,
                   span<DynamicEntry*> dt_entries);

  template<class ELF_T>
  ok_error_t patch_dynamic_table(span<DynamicEntry*> entries);

  private:
  Binary& elf_;
  const uint64_t phdr_offset_ = 0;
  const uint64_t phdr_size_ = 0;
  const uint64_t phdr_end_ = 0;
};


}
