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
#include "ELF/relocator/PhdrTableSections.hpp"
#include "ELF/DataHandler/Handler.hpp"

#include "LIEF/BinaryStream/SpanStream.hpp"

#include "LIEF/ELF/Relocation.hpp"
#include "LIEF/ELF/Symbol.hpp"

#include "logging.hpp"

namespace LIEF::ELF::details {
inline std::optional<uint64_t> get_relative_target(const Binary& bin,
                                                   const Relocation& R) {
  const bool use_addend =
      R.is_rela() ||
      (R.is_android_packed() && bin.has(DynamicEntry::TAG::ANDROID_RELA));
  if (use_addend) {
    return R.addend();
  }

  const bool is64 = bin.type() == Header::CLASS::ELF64 ||
                    R.type() == Relocation::TYPE::X86_64_RELATIVE64 ||
                    R.type() == Relocation::TYPE::SH_RELATIVE64;

  const size_t size = is64 ? sizeof(uint64_t) : sizeof(uint32_t);
  SpanStream stream = bin.get_content_from_virtual_address(R.address(), size);

  if (stream.size() != size) {
    return std::nullopt;
  }
  stream.set_endian_swap(bin.should_swap());

  return is64 ? *stream.read<uint64_t>() : *stream.read<uint32_t>();
}

Segment* PhdrTableSections::first_load(uint64_t* alignment) {
  Segment* first_load = nullptr;

  for (std::unique_ptr<Segment>& S : elf_.segments_) {
    if (!S->is_load()) {
      continue;
    }

    if (alignment != nullptr) {
      *alignment = std::max<uint64_t>(*alignment, S->alignment());
    }

    if (first_load == nullptr) {
      first_load = S.get();
      continue;
    }

    if (S->virtual_address() < first_load->virtual_address()) {
      first_load = S.get();
    }
  }
  return first_load;
}

Segment* PhdrTableSections::second_load(Segment& first) {
  Segment* second_load = nullptr;
  for (std::unique_ptr<Segment>& S : elf_.segments_) {
    if (!S->is_load()) {
      continue;
    }
    if (&first == S.get()) {
      continue;
    }

    if (S->virtual_address() == first.virtual_address()) {
      return nullptr;
    }
    if (second_load == nullptr ||
        S->virtual_address() < second_load->virtual_address())
    {
      second_load = S.get();
    }
  }
  return second_load;
}

bool PhdrTableSections::can_shift_segments(const Segment& first,
                                           uint64_t used_padding) const {
  const uint64_t end = first.physical_size();
  for (const Segment& S : elf_.segments()) {
    if (&S == &first) {
      continue;
    }

    const uint64_t offset = S.file_offset();
    const uint64_t size = S.physical_size();

    if (S.is_phdr()) {
      if (offset != phdr_offset() || S.virtual_address() != offset ||
          size != phdr_end() - offset || S.virtual_size() != size)
      {
        return false;
      }
      continue;
    }

    if (size == 0 || offset >= end + used_padding) {
      continue;
    }

    if (offset < phdr_end() && size <= phdr_end() - offset) {
      continue;
    }

    // If the segment points in the movable slice [phdr_end(), end) or in the
    // padding area we can't safely use the strategy.
    //
    // This is fine only for a non-LOAD segment as long as it is inside the slice
    // and mapped at its file offset (like the first LOAD)
    bool cannot_follow_shift = S.is_load() || offset < phdr_end() ||
                               offset >= end || size > end - offset ||
                               S.virtual_address() != offset ||
                               S.virtual_size() != size;
    if (cannot_follow_shift) {
      return false;
    }
  }
  return true;
}


std::optional<std::vector<Section*>>
    PhdrTableSections::sections_to_move(Segment& first_load, uint64_t va_start,
                                        uint64_t va_end, uint64_t base,
                                        uint64_t end, uint64_t* alignment) {
  const span<const uint8_t> content = first_load.content();
  if (end > content.size() ||
      (va_start <= elf_.entrypoint() && elf_.entrypoint() < va_end))
  {
    return std::nullopt;
  }


  std::vector<Section*> moved_sections;
  for (Section& S : elf_.sections()) {
    if (S.is_frame() || S.size() == 0) {
      continue;
    }

    const uint64_t sec_start = S.file_offset();
    const uint64_t sec_end = sec_start + S.size();

    if (sec_end < sec_start) {
      return std::nullopt;
    }

    bool in_range = false;

    if (S.type() != Section::TYPE::NOBITS) {
      in_range = sec_start < end && sec_end > phdr_end();
    } else {
      in_range = va_start <= S.virtual_address() && S.virtual_address() < va_end;
    }

    if (!in_range) {
      continue;
    }

    bool can_move = this->can_move(S);

    if (!can_move) {
      LIEF_DEBUG("Section '{}' is owned by the segment but can't be moved",
                 S.name());
      return std::nullopt;
    }

    if (!S.has(Section::FLAGS::ALLOC)) {
      LIEF_DEBUG("Expecting the `ALLOC` flag for section '{}' to be movable",
                 S.name());
      return std::nullopt;
    }

    if (S.has(Section::FLAGS::WRITE) || S.has(Section::FLAGS::EXECINSTR)) {
      LIEF_DEBUG("Section '{}' is writable and/or executable. Can't move",
                 S.name());
      return std::nullopt;
    }

    can_move = phdr_end() <= sec_start && sec_end <= end &&
               S.virtual_address() == base + sec_start;

    if (!can_move) {
      LIEF_DEBUG("Section '{}' is wrongly placed to be moved", S.name());
      return std::nullopt;
    }
    moved_sections.push_back(&S);

    if (alignment != nullptr) {
      *alignment = std::max<uint64_t>(*alignment, S.alignment());
    }
  }

  // Normalize sections by on-disk offset order
  std::sort(moved_sections.begin(), moved_sections.end(),
            [](const Section* lhs, const Section* rhs) {
              return lhs->file_offset() < rhs->file_offset();
            });

  uint64_t cursor = phdr_end();

  // check that the holes between sections is zero. LIEF is conservative:
  // if padding or content non described by a section is not 0, we don't
  // relocate with this strategy.
  for (const Section* S : moved_sections) {
    const uint64_t offset = S->file_offset();
    if (offset < cursor || offset != align(cursor, S->alignment())) {
      return std::nullopt;
    }

    bool is_zero_padding =
        std::all_of(content.begin() + cursor, content.begin() + offset,
                    [](uint8_t byte) { return byte == 0; });

    if (!is_zero_padding) {
      return std::nullopt;
    }

    cursor = offset + S->size();
  }

  if (cursor != end) {
    return std::nullopt;
  }

  return moved_sections;
}

bool PhdrTableSections::check_relocation(const Relocation& R, uint64_t va_start,
                                         uint64_t va_end) const {
  const uint64_t address = R.address();
  if (va_start <= address && address < va_end) {
    LIEF_DEBUG("Relocation at {:#x} patches a movable section", address);
    return false;
  }

  if (!R.is_relative() && !R.is_relatively_encoded()) {
    return R.type() != Relocation::TYPE::UNKNOWN &&
           elf_.header().machine_type() != ARCH::MIPS;
  }

  const std::optional<uint64_t> target = get_relative_target(elf_, R);
  if (!target) {
    return false;
  }

  if (va_start <= *target && *target < va_end) {
    LIEF_DEBUG("Relocation at {:#x} references a movable section ({:#x})", address,
               *target);
    return false;
  }

  return true;
}


bool PhdrTableSections::can_move(const Section& S) const {
  switch (S.type()) {
    case Section::TYPE::NOTE:
    case Section::TYPE::HASH:
    case Section::TYPE::GNU_HASH:
    case Section::TYPE::DYNSYM:
    case Section::TYPE::GNU_VERSYM:
    case Section::TYPE::GNU_VERDEF:
    case Section::TYPE::GNU_VERNEED:
    case Section::TYPE::RELA:
    case Section::TYPE::REL:
    case Section::TYPE::RELR:
    case Section::TYPE::ANDROID_REL:
    case Section::TYPE::ANDROID_RELA:
    case Section::TYPE::ANDROID_RELR:
    case Section::TYPE::MIPS_ABIFLAGS:
    case Section::TYPE::MIPS_REGINFO:
    case Section::TYPE::MIPS_XHASH: return true;

    case Section::TYPE::STRTAB:
    {
      if (const DynamicEntry* dt_strtab = elf_.get(DynamicEntry::TAG::STRTAB)) {
        return dt_strtab->value() == S.virtual_address();
      }
      return false;
    }

    // The `.interp` section is the **ONLY** PROGBITS section that can be
    // moved (in comparison with `.text` which is also a PROGBITS section)
    case Section::TYPE::PROGBITS:
    {
      if (const Segment* pt_interp = elf_.get(Segment::TYPE::INTERP)) {
        return pt_interp->virtual_address() == S.virtual_address() &&
               pt_interp->file_offset() == S.file_offset() &&
               pt_interp->physical_size() == S.size();
      }
      return false;
    }
    default: return false;
  }
}

std::optional<std::vector<DynamicEntry*>>
    PhdrTableSections::dt_entries(uint64_t va_start, uint64_t va_end) {

  std::vector<DynamicEntry*> entries;
  for (DynamicEntry& dt : elf_.dynamic_entries()) {
    const uint64_t value = dt.value();
    bool in_range = va_start <= value && value < va_end;

    if (!in_range) {
      continue;
    }

    switch (dt.tag()) {
      case DynamicEntry::TAG::HASH:
      case DynamicEntry::TAG::STRTAB:
      case DynamicEntry::TAG::SYMTAB:
      case DynamicEntry::TAG::RELA:
      case DynamicEntry::TAG::REL:
      case DynamicEntry::TAG::JMPREL:
      case DynamicEntry::TAG::RELR:
      case DynamicEntry::TAG::GNU_HASH:
      case DynamicEntry::TAG::VERSYM:
      case DynamicEntry::TAG::VERDEF:
      case DynamicEntry::TAG::VERNEED:
      case DynamicEntry::TAG::ANDROID_REL:
      case DynamicEntry::TAG::ANDROID_RELA:
      case DynamicEntry::TAG::ANDROID_RELR:
      case DynamicEntry::TAG::MIPS_XHASH:
        entries.push_back(&dt);
        break;
        // Known entries which don't hold addresses
      case DynamicEntry::TAG::NEEDED:
      case DynamicEntry::TAG::PLTRELSZ:
      case DynamicEntry::TAG::RELASZ:
      case DynamicEntry::TAG::RELAENT:
      case DynamicEntry::TAG::STRSZ:
      case DynamicEntry::TAG::SYMENT:
      case DynamicEntry::TAG::SONAME:
      case DynamicEntry::TAG::RPATH:
      case DynamicEntry::TAG::RELSZ:
      case DynamicEntry::TAG::RELENT:
      case DynamicEntry::TAG::PLTREL:
      case DynamicEntry::TAG::INIT_ARRAYSZ:
      case DynamicEntry::TAG::FINI_ARRAYSZ:
      case DynamicEntry::TAG::RUNPATH:
      case DynamicEntry::TAG::FLAGS:
      case DynamicEntry::TAG::PREINIT_ARRAYSZ:
      case DynamicEntry::TAG::RELRSZ:
      case DynamicEntry::TAG::RELRENT:
      case DynamicEntry::TAG::RELACOUNT:
      case DynamicEntry::TAG::RELCOUNT:
      case DynamicEntry::TAG::FLAGS_1:
      case DynamicEntry::TAG::VERDEFNUM:
      case DynamicEntry::TAG::VERNEEDNUM:
      case DynamicEntry::TAG::AUXILIARY:
      case DynamicEntry::TAG::FILTER:
      case DynamicEntry::TAG::ANDROID_RELSZ:
      case DynamicEntry::TAG::ANDROID_RELASZ:
      case DynamicEntry::TAG::ANDROID_RELRSZ:
      case DynamicEntry::TAG::ANDROID_RELRENT:
      case DynamicEntry::TAG::ANDROID_RELRCOUNT: break;

      default: return std::nullopt;
    }
  }
  return entries;
}

ok_error_t PhdrTableSections::insert_page(uint64_t size, uint64_t end) {
  LIEF_DEBUG("ld.lld layout. Inserting {:#010x} bytes in the file", size);

  if (!elf_.datahandler_->make_hole(end, size)) {
    LIEF_ERR("Allocation failed");
    return make_error_code(lief_errors::runtime_error);
  }

  elf_.shift_sections(end, size, /*shift_address=*/false);

  for (std::unique_ptr<Segment>& S : elf_.segments_) {
    if (S->file_offset() >= end) {
      S->file_offset(S->file_offset() + size);
    }
  }

  Header& hdr = elf_.header();

  if (hdr.section_headers_offset() >= end) {
    hdr.section_headers_offset(hdr.section_headers_offset() + size);
  }

  return ok();
}

ok_error_t PhdrTableSections::shift(uint64_t delta, uint64_t end,
                                    uint64_t va_start, uint64_t va_end,
                                    span<Section*> moved_sections,
                                    span<DynamicEntry*> dt_entries) {
  // Shift the raw content and update the references to the shifted sections
  if (auto is_ok = elf_.datahandler_->shift(phdr_end(), end, delta); !is_ok) {
    LIEF_ERR("Can't shift the content of the first LOAD segment");
    return make_error_code(is_ok.error());
  }

  // Shift the sections that can be moved
  for (Section* S : moved_sections) {
    S->virtual_address(S->virtual_address() + delta);
    S->offset(S->offset() + delta);
  }

  for (DynamicEntry* dt : dt_entries) {
    dt->value(dt->value() + delta);
  }

  // `ld.so` and static PIE binaries read their table through `_DYNAMIC`
  // which must be patched in place, even if the `PT_DYNAMIC` segment is relocated
  // later
  (elf_.type() == Header::CLASS::ELF32) ?
      patch_dynamic_table<details::ELF32>(dt_entries) :
      patch_dynamic_table<details::ELF64>(dt_entries);


  for (Symbol& symbol : elf_.symbols()) {
    bool should_skip = symbol.type() == Symbol::TYPE::TLS ||
                       symbol.shndx() == Symbol::SECTION_INDEX::UNDEF ||
                       symbol.shndx() == Symbol::SECTION_INDEX::ABS;
    if (should_skip) {
      continue;
    }

    if (va_start <= symbol.value() && symbol.value() < va_end) {
      symbol.value(symbol.value() + delta);
    }
  }

  for (Segment& S : elf_.segments()) {
    if (S.is_load()) {
      continue;
    }

    if (S.is_phdr()) {
      S.physical_size(S.physical_size() + delta);
      S.virtual_size(S.virtual_size() + delta);
      continue;
    }

    if (phdr_end() <= S.file_offset() &&
        S.file_offset() + S.physical_size() <= end)
    {
      S.file_offset(S.file_offset() + delta);
      S.virtual_address(S.virtual_address() + delta);
      S.physical_address(S.physical_address() + delta);
      continue;
    }
  }
  return ok();
}

template<class ELF_T>
ok_error_t PhdrTableSections::patch_dynamic_table(span<DynamicEntry*> entries) {
  using Elf_Dyn = typename ELF_T::Elf_Dyn;
  using Elf_Xword = typename ELF_T::Elf_Xword;

  Segment* pt_dynamic = elf_.get(Segment::TYPE::DYNAMIC);

  if (pt_dynamic == nullptr || entries.empty()) {
    return ok();
  }

  const ARCH arch = elf_.header().machine_type();

  SpanStream stream = pt_dynamic->content();
  stream.set_endian_swap(elf_.should_swap());

  vector_iostream table(elf_.should_swap());

  while (auto raw = stream.read<Elf_Dyn>()) {
    const DynamicEntry::TAG tag = DynamicEntry::from_value(raw->d_tag, arch);
    const auto it = std::find_if(entries.begin(), entries.end(),
                                 [tag](const DynamicEntry* entry) {
                                   return entry->tag() == tag;
                                 });

    if (it != entries.end()) {
      raw->d_un.d_val = Elf_Xword((*it)->value());
    }
    table.write(*raw);
  }

  pt_dynamic->content(table.raw());
  return ok();
}

ok_error_t PhdrTableSections::padding_can_be_used(Segment& first_load,
                                                  uint64_t end,
                                                  uint64_t used_padding) const {
  const std::vector<uint8_t>& content = elf_.datahandler_->content();

  if (end > content.size()) {
    return make_error_code(lief_errors::read_out_of_bound);
  }

  if (used_padding > content.size() - end) {
    return make_error_code(lief_errors::read_out_of_bound);
  }

  if (elf_.contains_sections(end, end + used_padding)) {
    return make_error_code(lief_errors::not_supported);
  }

  if (!can_shift_segments(first_load, used_padding)) {
    return make_error_code(lief_errors::not_supported);
  }

  bool not_zero_padding =
      std::any_of(content.begin() + end, content.begin() + end + used_padding,
                  [](uint8_t byte) { return byte != 0; });

  if (not_zero_padding) {
    return make_error_code(lief_errors::not_supported);
  }

  return ok();
}


template ok_error_t
    PhdrTableSections::patch_dynamic_table<details::ELF32>(span<DynamicEntry*>);
template ok_error_t
    PhdrTableSections::patch_dynamic_table<details::ELF64>(span<DynamicEntry*>);


}
