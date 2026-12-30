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
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <fstream>
#include <iterator>
#include <set>
#include <vector>

#include "LIEF/ELF/Builder.hpp"

#include "LIEF/ELF/Binary.hpp"
#include "LIEF/ELF/Note.hpp"
#include "LIEF/ELF/Relocation.hpp"
#include "LIEF/ELF/Section.hpp"
#include "LIEF/ELF/Segment.hpp"
#include "LIEF/ELF/Symbol.hpp"


#include "Builder.tcc"
#include "endianness.hpp"

#include "ELF/elf_utils.hpp"
#include "ExeLayout.hpp"
#include "ObjectFileLayout.hpp"


namespace LIEF::ELF {

Builder::~Builder() = default;

Builder::Builder(Binary& binary, const config_t& config) :
  config_{config},
  binary_{&binary} {
  const Header::FILE_TYPE type = binary.header().file_type();
  switch (type) {
    case Header::FILE_TYPE::CORE:
    case Header::FILE_TYPE::DYN:
    case Header::FILE_TYPE::EXEC:
    {
      layout_ = std::make_unique<ExeLayout>(binary, should_swap(), config_);
      break;
    }

    case Header::FILE_TYPE::REL:
    {
      layout_ = std::make_unique<ObjectFileLayout>(binary, should_swap(), config_);
      break;
    }

    default:
    {
      LIEF_ERR("Unsupported ELF type: {}", to_string(type));
      break;
    }
  }
  ios_.reserve(binary.original_size());
  ios_.set_endian_swap(should_swap());
}


bool Builder::should_swap() const {
  return binary_->get_abstract_header().endianness() ==
         SWAPPED_ENDIANNESS<LIEF::Header::ENDIANNESS>;
}


ok_error_t Builder::build() {
  if (layout_ == nullptr) {
    return make_error_code(lief_errors::not_supported);
  }

  const Header::CLASS elf_class = binary_->type();
  if (elf_class != Header::CLASS::ELF32 && elf_class != Header::CLASS::ELF64) {
    LIEF_ERR("Invalid ELF class");
    return make_error_code(lief_errors::file_format_error);
  }

  auto res = binary_->type() == Header::CLASS::ELF32 ? build<details::ELF32>() :
                                                       build<details::ELF64>();
  if (!res) {
    LIEF_ERR("Builder failed");
  }
  return res;
}

const std::vector<uint8_t>& Builder::get_build() {
  return ios_.raw();
}

void Builder::write(const std::string& filename) const {
  std::ofstream output_file{filename,
                            std::ios::out | std::ios::binary | std::ios::trunc};
  if (!output_file) {
    LIEF_ERR("Failed to open {}", filename);
    return;
  }
  write(output_file);
}

void Builder::write(std::ostream& os) const {
  std::vector<uint8_t> content;
  ios_.move(content);
  os.write(reinterpret_cast<const char*>(content.data()), content.size());
}

uint32_t Builder::sort_dynamic_symbols() {
  const auto it_begin = binary_->dynamic_symbols_.begin();
  const auto it_end = binary_->dynamic_symbols_.end();

  const auto it_first_non_local_symbol =
      std::stable_partition(it_begin, it_end,
                            [](const std::unique_ptr<Symbol>& sym) {
                              return sym->is_local();
                            });

  const uint32_t first_non_local_symbol_index =
      std::distance(it_begin, it_first_non_local_symbol);

  if (Section* section = binary_->get_section(".dynsym")) {
    if (section->information() != first_non_local_symbol_index) {
      // TODO: Erase null entries of dynamic symbol table and symbol version
      // table if the .dynsym section info is smaller than the number of null
      // entries.
      LIEF_DEBUG("Info field of {} section changed from {:d} to {:d}",
                 section->name(), section->information(),
                 first_non_local_symbol_index);

      section->information(first_non_local_symbol_index);
    }
  }

  const auto it_first_exported_symbol =
      std::stable_partition(it_first_non_local_symbol, it_end,
                            [](const std::unique_ptr<Symbol>& sym) {
                              return sym->shndx() == Symbol::SECTION_INDEX::UNDEF;
                            });

  const uint32_t first_exported_symbol_index =
      std::distance(it_begin, it_first_exported_symbol);
  return first_exported_symbol_index;
}


// Check if an object file has relocations that are written back as they are in the
// original file (i.e. not rebuilt from Binary::object_relocations())
static bool has_raw_relocations(const Binary& binary) {
  if (binary.header().file_type() != Header::FILE_TYPE::REL) {
    return false;
  }
  static constexpr uint64_t SHT_CREL = 0x40000014;
  std::unordered_set<const Section*> rebuilt;
  for (const Relocation& relocation : binary.object_relocations()) {
    rebuilt.insert(relocation.section());
  }
  const auto sections = binary.sections();
  return std::any_of(sections.begin(), sections.end(), [&](const Section& sec) {
    const Section::TYPE type = sec.type();
    if (sec.size() == 0) {
      return false;
    }
    if (type == Section::TYPE::REL || type == Section::TYPE::RELA) {
      const uint32_t target = sec.information();
      return target >= sections.size() || rebuilt.count(&sections[target]) == 0;
    }
    return static_cast<uint64_t>(type) == SHT_CREL;
  });
}

void Builder::sort_symtab_symbols(Section& symtab) {
  Binary::symbols_t& symbols = binary_->symtab_symbols_;
  const auto is_local = [](const std::unique_ptr<Symbol>& sym) {
    return sym->is_local();
  };

  if (!std::is_partitioned(symbols.begin(), symbols.end(), is_local)) {
    if (has_raw_relocations(*binary_)) {
      LIEF_ERR("Can't move the local symbols of {} before the other ones: the "
               "relocations that use their index are not parsed",
               symtab.name());
      return;
    }
    // These indices are not updated. With a null `sh_link` the linkers ignore
    // the section and consider that all the symbols are address-significant.
    for (std::unique_ptr<Section>& section : binary_->sections_) {
      if (section->type() == Section::TYPE::LLVM_ADDRSIG) {
        section->link(0);
      }
    }
  }

  // The `sh_info` of the SHT_GROUP sections is the index of a symbol
  std::vector<std::pair<Section*, const Symbol*>> signatures;
  for (const std::unique_ptr<Section>& section : binary_->sections_) {
    if (section->type() == Section::TYPE::GROUP &&
        section->information() < symbols.size())
    {
      signatures.emplace_back(section.get(),
                              symbols[section->information()].get());
    }
  }

  const auto it_first_non_local_symbol =
      std::stable_partition(symbols.begin(), symbols.end(), is_local);

  const auto first_non_local_symbol_index =
      static_cast<uint32_t>(std::distance(symbols.begin(),
                                          it_first_non_local_symbol));

  if (first_non_local_symbol_index != symtab.information()) {
    LIEF_INFO("information of {} section changes from {:d} to {:d}", symtab.name(),
              symtab.information(), first_non_local_symbol_index);
    symtab.information(first_non_local_symbol_index);
  }

  if (signatures.empty()) {
    return;
  }

  std::unordered_map<const Symbol*, uint32_t> indices;
  indices.reserve(symbols.size());
  for (size_t i = 0; i < symbols.size(); ++i) {
    indices.emplace(symbols[i].get(), static_cast<uint32_t>(i));
  }
  for (const auto& [group, symbol] : signatures) {
    group->information(indices.at(symbol));
  }
}


ok_error_t Builder::build_empty_symbol_gnuhash() {
  LIEF_DEBUG("Building empty GNU hash");
  Section* gnu_hash_section = binary_->get(Section::TYPE::GNU_HASH);

  if (gnu_hash_section == nullptr) {
    LIEF_ERR("SHT_GNU_HASH section not found");
    return make_error_code(lief_errors::not_found);
  }

  vector_iostream content(should_swap());
  const uint32_t nb_buckets = 1;
  const uint32_t shift2 = 0;
  const uint32_t maskwords = 1;
  const uint32_t symndx = 1; // 0 is reserved

  // nb_buckets
  content.write<uint32_t>(nb_buckets);

  // symndx
  content.write<uint32_t>(symndx);

  // maskwords
  content.write<uint32_t>(maskwords);

  // shift2
  content.write<uint32_t>(shift2);

  // fill with 0
  content.align(gnu_hash_section->size(), 0);
  gnu_hash_section->content(content.raw());
  return ok();
}

Section* Builder::dynamic_table_section() {
  if (Section* section = binary_->dynamic_section()) {
    return section;
  }
  return binary_->get_section(".dynamic");
}

void Builder::update_dynamic_location(Segment& pt_dynamic) {
  const Segment* load = get_dynamic_load_segment(*binary_, pt_dynamic);
  if (load == nullptr) {
    return;
  }

  const uint64_t rel_offset =
      pt_dynamic.virtual_address() - load->virtual_address();
  const uint64_t mapped_offset = load->file_offset() + rel_offset;
  const uint64_t file_offset = pt_dynamic.file_offset();

  if (mapped_offset == file_offset) {
    return;
  }

  const uint64_t table_size = pt_dynamic.physical_size();
  const uint64_t backed_size = load->content().size();
  const bool is_file_backed = table_size > 0 && rel_offset <= backed_size &&
                              table_size <= backed_size - rel_offset;

  if (!is_file_backed) {
    LIEF_DEBUG("The dynamic table mapped at {:#x} is not backed by the file",
               pt_dynamic.virtual_address());
    return;
  }

  LIEF_DEBUG("The dynamic table is mapped from the offset {:#x}: moving "
             "PT_DYNAMIC from {:#x}",
             mapped_offset, file_offset);

  pt_dynamic.file_offset(mapped_offset);
  const bool has_moved = pt_dynamic.file_offset() == mapped_offset;

  if (Section* section = dynamic_table_section(); section != nullptr && has_moved)
  {
    section->virtual_address(pt_dynamic.virtual_address());
    section->offset(mapped_offset);
  }
}

ok_error_t Builder::update_note_section(const Note& note,
                                        std::set<const Note*>& notes) {
  Segment* segment_note = binary_->get(Segment::TYPE::NOTE);
  if (segment_note == nullptr) {
    LIEF_ERR("PT_NOTE segment not found");
    return make_error_code(lief_errors::not_found);
  }

  auto res_secname = Note::type_to_section(note.type());
  if (!res_secname) {
    LIEF_ERR("Unknown section name for note '{}'", to_string(note.type()));
    return make_error_code(lief_errors::not_supported);
  }

  Section* note_sec = binary_->get_section(*res_secname);
  if (!note_sec) {
    LIEF_ERR("Section '{}' not found", *res_secname);
    return make_error_code(lief_errors::not_found);
  }

  const auto& offset_map = static_cast<ExeLayout*>(layout_.get())->note_off_map();
  auto it_offset = offset_map.find(&note);
  if (it_offset == offset_map.end()) {
    LIEF_ERR("Offset not found for note '{}'", to_string(note.type()));
    return make_error_code(lief_errors::not_found);
  }

  if (!notes.insert(&note).second) {
    LIEF_DEBUG("Note '{}' already processed", to_string(note.type()));
    note_sec->virtual_address(0);
    note_sec->size(note_sec->size() + note.size());
    return ok_t();
  }

  const uint64_t note_offset = it_offset->second;
  note_sec->offset(segment_note->file_offset() + note_offset);
  note_sec->size(note.size());
  note_sec->virtual_address(segment_note->virtual_address() + note_offset);

  if (note.type() == Note::TYPE::GNU_PROPERTY_TYPE_0) {
    if (Segment* seg = binary_->get(Segment::TYPE::GNU_PROPERTY)) {
      seg->file_offset(note_sec->offset());
      seg->physical_size(note_sec->size());
      seg->virtual_address(note_sec->virtual_address());
      seg->physical_address(note_sec->virtual_address());
      seg->virtual_size(note_sec->size());
    }
  }
  return ok();
}

}
