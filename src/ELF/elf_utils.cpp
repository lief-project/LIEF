/* Copyright 2026 R. Thomas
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
#include "ELF/elf_utils.hpp"
#include "ELF/Structures.hpp"

#include "logging.hpp"

#include "LIEF/BinaryStream/BinaryStream.hpp"
#include "LIEF/ELF/Binary.hpp"
#include "LIEF/ELF/Header.hpp"
#include "LIEF/ELF/Segment.hpp"

namespace LIEF::ELF {

std::optional<elf_file_info_t> get_info(BinaryStream& strm) {
  elf_file_info_t info{};
  auto header = strm.read<ELF::details::Elf64_Ehdr>();
  if (!header) {
    LIEF_ERR("Failed to read ELF Header");
    return std::nullopt;
  }

  const auto cls = static_cast<Header::CLASS>(header->e_ident[Header::ELI_CLASS]);
  const auto data =
      static_cast<Header::ELF_DATA>(header->e_ident[Header::ELI_DATA]);
  if (cls != Header::CLASS::ELF64 || data != Header::ELF_DATA::LSB) {
    LIEF_WARN("{} only supports 64-bit little-endian ELF images", __FUNCTION__);
    return std::nullopt;
  }

  strm.setpos(header->e_phoff);
  info.phnum = header->e_phnum;
  info.phdr_off = header->e_phoff;
  for (size_t i = 0; i < header->e_phnum; ++i) {
    auto phdr = strm.read<ELF::details::Elf64_Phdr>();
    if (!phdr) {
      LIEF_WARN("Failed to read Elf_Phdr[{}]", i);
      break;
    }
    static_assert((int)Segment::TYPE::LOAD == 1);
    static_assert((int)Segment::TYPE::PHDR == 6);
    if (phdr->p_type == (int)Segment::TYPE::PHDR) {
      info.phdr_vaddr = phdr->p_vaddr;
    } else if (phdr->p_type == (int)Segment::TYPE::LOAD) {
      info.imagebase = std::min<uintptr_t>(info.imagebase, phdr->p_vaddr);
      info.end_address =
          std::max<uintptr_t>(info.end_address, phdr->p_vaddr + phdr->p_memsz);
    }
  }

  if (info.imagebase == uintptr_t(-1) || info.end_address < info.imagebase) {
    LIEF_WARN("No loadable segment found while probing the ELF image");
    return std::nullopt;
  }

  return info;
}

static bool is_mapped_by(const Segment& pt_dynamic, const Segment& load) {
  const uint64_t dyn_start = pt_dynamic.virtual_address();
  const uint64_t dyn_size = pt_dynamic.virtual_size();
  const uint64_t load_start = load.virtual_address();
  const uint64_t load_size = load.virtual_size();

  if (dyn_size == 0 || dyn_start < load_start) {
    return false;
  }

  const uint64_t rel_offset = dyn_start - load_start;
  return rel_offset < load_size && dyn_size <= load_size - rel_offset;
}

const Segment* get_dynamic_load_segment(const Binary& elf,
                                        const Segment& pt_dynamic) {
  // As demonstrated in the library: ELF32_x86_library_libshellx.so
  // we need to consider overlapping segments and take the "latest" one since
  // this is what the loader would do.
  const Segment* last_load_segment = nullptr;
  for (const Segment& segment : elf.segments()) {
    if (segment.is_load() && is_mapped_by(pt_dynamic, segment)) {
      last_load_segment = &segment;
    }
  }
  return last_load_segment;
}

}
