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
#include "LIEF/PE/Binary.hpp"
#include "LIEF/PE/LoadConfigurations/CHPEMetadata/MetadataARM64.hpp"
#include "LIEF/PE/LoadConfigurations/LoadConfiguration.hpp"
#include "LIEF/PE/Relocation.hpp"
#include "LIEF/PE/RelocationEntry.hpp"
#include "LIEF/PE/Section.hpp"
#include "LIEF/PE/TLS.hpp"
#include "LIEF/PE/utils.hpp"
#include "LIEF/utils.hpp"

#include "PE/Structures.hpp"

#include <spdlog/fmt/fmt.h>

#include <algorithm>
#include <cstddef>
#include <limits>


namespace LIEF::PE {

static std::string format_entry_name(const ImportEntry& entry) {
  return entry.is_ordinal() ? fmt::format("#{:04d}", entry.ordinal()) :
                              std::string(entry.name());
}

class LayoutChecker {
  public:
  static constexpr uint32_t DEFAULT_PAGE_SIZE = 0x1000;
  static constexpr uint32_t MAX_SIZEOF_IMAGE = 0x77000000;
  static constexpr uint64_t MIN_ARM64_IMAGEBASE = uint64_t{1} << 32;

  LayoutChecker() = delete;
  LayoutChecker(const Binary& bin, LAYOUT_MODE mode, bool hvci) :
    pe(bin),
    arch(bin.header().machine()),
    e_lfanew(bin.dos_header().addressof_new_exeheader()),
    filesz(bin.original_size()),
    section_alignment(bin.optional_header().section_alignment()),
    file_alignment(bin.optional_header().file_alignment()),
    sizeof_headers(bin.optional_header().sizeof_headers()),
    vaddr_start(bin.imagebase()),
    vaddr_end(bin.imagebase() + bin.virtual_size()),
    is_driver(is_checked_as_driver(bin, mode)),
    hvci(is_driver && hvci && supports_hvci(arch)) {}

  static bool is_checked_as_driver(const Binary& bin, LAYOUT_MODE mode) {
    switch (mode) {
      case LAYOUT_MODE::USER: return false;
      case LAYOUT_MODE::KERNEL: return true;
      case LAYOUT_MODE::AUTO: break;
    }
    return bin.is_kernel_driver();
  }

  static bool supports_hvci(Header::MACHINE_TYPES arch) {
    return arch == Header::MACHINE_TYPES::AMD64 ||
           arch == Header::MACHINE_TYPES::ARM64;
  }

  bool check_dos_header();
  bool check_header();
  bool check_opt_header();
  bool check_section_table();
  bool check_sections();
  bool check_unaligned_sections();
  bool check_code_integrity();
  bool check_load_config();
  bool check_guard_tables(const LoadConfiguration& config);
  bool check_dynamic_relocation_table(const LoadConfiguration& config);
  bool check_hybrid_metadata(const CHPEMetadataARM64& metadata);
  bool check_guard_table(const LoadConfiguration& config, const char* name,
                         uint64_t table, uint32_t count);
  bool check_imports();
  bool check_strong_code();
  bool check_driver_imports();
  bool check_driver_iat(const DataDirectory& iat_dir);
  bool check_driver_thunks();
  bool check_driver_load_config();
  bool check_tls();
  bool check_relocations();
  bool check_relocation_dir(const DataDirectory& dir);

  bool is_legacy_arch() const {
    return arch == Header::MACHINE_TYPES::I386 ||
           arch == Header::MACHINE_TYPES::AMD64;
  }

  bool runs_on_arm64() const {
    return !is_legacy_arch() || pe.is_arm64ec();
  }

  bool has_base_relocations() const {
    const DataDirectory* reloc_dir = pe.relocation_dir();
    if (reloc_dir == nullptr) {
      return false;
    }

    return reloc_dir->RVA() != 0 || reloc_dir->size() != 0;
  }

  bool has_code() const {
    const auto sections = pe.sections();
    return std::any_of(
        sections.begin(), sections.end(), [](const Section& section) {
          return section.has_characteristic(Section::CHARACTERISTICS::MEM_EXECUTE);
        }
    );
  }

  bool must_be_relocatable() const {
    if (!has_base_relocations() && !has_code()) {
      return false;
    }

    return !is_legacy_arch() ||
           pe.optional_header().has(
               OptionalHeader::DLL_CHARACTERISTICS::APPCONTAINER
           );
  }

  bool is_relocated_by_kernel() const {
    const DataDirectory* reloc_dir = pe.relocation_dir();
    if (reloc_dir == nullptr || reloc_dir->RVA() == 0 || reloc_dir->size() == 0) {
      return false;
    }

    if (!is_legacy_arch()) {
      return true;
    }

    if (pe.header().has_characteristic(Header::CHARACTERISTICS::RELOCS_STRIPPED)) {
      return false;
    }

    const OptionalHeader& opt_hdr = pe.optional_header();

    return opt_hdr.has(OptionalHeader::DLL_CHARACTERISTICS::DYNAMIC_BASE) ||
           opt_hdr.has(OptionalHeader::DLL_CHARACTERISTICS::APPCONTAINER);
  }

  uint64_t mapped_size() const {
    return align(pe.optional_header().sizeof_image(), DEFAULT_PAGE_SIZE);
  }

  uint32_t imagebase_offset() const {
    return e_lfanew + sizeof(details::pe_header) +
           (is_pe64() ? offsetof(details::pe64_optional_header, ImageBase) :
                        offsetof(details::pe32_optional_header, ImageBase));
  }

  // Return the first executable section that shares a page with the range
  // [rva, rva + size)
  const Section* find_executable_section(uint64_t rva, uint64_t size) const {
    if (size == 0) {
      return nullptr;
    }

    const uint64_t start = align_down(rva, DEFAULT_PAGE_SIZE);
    const uint64_t end = align(rva + size, DEFAULT_PAGE_SIZE);

    for (const Section& section : pe.sections()) {
      if (!section.has_characteristic(Section::CHARACTERISTICS::MEM_EXECUTE)) {
        continue;
      }

      const uint32_t vsize = section.virtual_size() != 0 ?
                                 section.virtual_size() :
                                 section.sizeof_raw_data();
      const uint64_t section_start =
          align_down(section.virtual_address(), DEFAULT_PAGE_SIZE);

      const uint64_t section_end =
          section.virtual_address() + align(vsize, section_alignment);

      if (section_start < end && start < section_end) {
        return &section;
      }
    }
    return nullptr;
  }

  bool check() {
    if (filesz == 0) {
      return error("Invalid filesz");
    }

    if (!check_dos_header()) {
      return false;
    }

    if (!check_header()) {
      return false;
    }

    if (!check_opt_header()) {
      return false;
    }

    if (!check_section_table()) {
      return false;
    }

    if (!check_sections()) {
      return false;
    }

    if (!check_code_integrity()) {
      return false;
    }

    if (hvci && !check_strong_code()) {
      return false;
    }

    if (!check_load_config()) {
      return false;
    }

    if (is_driver ? !check_driver_imports() : !check_imports()) {
      return false;
    }

    if (hvci && !check_driver_load_config()) {
      return false;
    }

    if (!check_tls()) {
      return false;
    }

    if (!check_relocations()) {
      return false;
    }

    return true;
  }

  bool error(std::string msg) {
    error_msg = std::move(msg);
    return false;
  }

  template<typename... Args>
  bool error(const char* fmt, const Args&... args) {
    error_msg = fmt::format(fmt::runtime(fmt), args...);
    return false;
  }

  const std::string& get_error() const {
    return error_msg;
  }

  uint32_t ptr_size() const {
    return pe.ptr_size();
  }

  bool is_pe64() const {
    return pe.optional_header().magic() == PE_TYPE::PE32_PLUS;
  }

  bool is_pe32() const {
    return pe.optional_header().magic() == PE_TYPE::PE32;
  }

  bool contains(uint64_t va) const {
    if (va == 0) {
      return true;
    }
    return vaddr_start <= va && va < vaddr_end;
  }

  bool contains(std::optional<uint64_t> va) const {
    return contains(va.value_or(0));
  }

  private:
  std::string error_msg;
  const Binary& pe;
  Header::MACHINE_TYPES arch;
  uint32_t e_lfanew = 0;
  uint64_t filesz = 0;
  uint32_t section_alignment = 0;
  uint32_t file_alignment = 0;
  uint64_t sizeof_headers = 0;
  uint64_t vaddr_start = 0;
  uint64_t vaddr_end = 0;
  bool is_driver = false;
  bool hvci = false;
};


bool LayoutChecker::check_dos_header() {
  static constexpr uint32_t SIZEOF_NT_HEADERS64 =
      sizeof(details::pe_header) + sizeof(details::pe64_optional_header) +
      details::DEFAULT_NUMBER_DATA_DIRECTORIES *
          sizeof(details::pe_data_directory);

  const DosHeader& dos = pe.dos_header();
  if (dos.magic() != /* MZ */ 0x5A4D) {
    return error("Invalid DOS Magic");
  }

  if (dos.addressof_new_exeheader() & 3) {
    return error("DOS.e_lfanew is not correctly aligned");
  }

  // According to `MiCreateImageFileMap`
  if (uint64_t{e_lfanew} + SIZEOF_NT_HEADERS64 > filesz) {
    return error("The NT headers are beyond the file size");
  }

  if (e_lfanew < sizeof(details::pe_dos_header)) {
    return error("DOS.e_lfanew is less than the size of the DOS header");
  }

  if (e_lfanew > section_alignment) {
    return error("DOS.e_lfanew is larger than the section's alignment");
  }
  return true;
}

bool LayoutChecker::check_header() {
  const Header& hdr = pe.header();
  if (arch == Header::MACHINE_TYPES::UNKNOWN && hdr.sizeof_optional_header() == 0)
  {
    return error("Header error: invalid machine type and size of optional header");
  }

  if (!hdr.has_characteristic(Header::CHARACTERISTICS::EXECUTABLE_IMAGE)) {
    return error("Header does not have the EXECUTABLE_IMAGE characteristic");
  }

  // This check is not really enforced by Windows
  if (hdr.numberof_sections() > 50) {
    return error("Invalid number of sections");
  }

  if (pe.type() == PE_TYPE::PE32) {
    if (arch != Header::MACHINE_TYPES::ARMNT &&
        arch != Header::MACHINE_TYPES::I386)
    {
      return error("Invalid Architecture");
    }
  }

  if (pe.type() == PE_TYPE::PE32_PLUS) {
    if (arch != Header::MACHINE_TYPES::AMD64 &&
        arch != Header::MACHINE_TYPES::ARM64)
    {
      return error("Invalid Architecture");
    }
  }
  if ((hdr.sizeof_optional_header() & 0x07) != 0) {
    return error("Size of OptionalHeader is wrongly aligned");
  }

  if (runs_on_arm64() &&
      hdr.has_characteristic(Header::CHARACTERISTICS::UP_SYSTEM_ONLY))
  {
    return error("UP_SYSTEM_ONLY is not supported on ARM64");
  }

  return true;
}


bool LayoutChecker::check_opt_header() {
  const OptionalHeader& opt_hdr = pe.optional_header();
  const bool has_stripped_relocs =
      pe.header().has_characteristic(Header::CHARACTERISTICS::RELOCS_STRIPPED);

  if (is_legacy_arch()) {
    if (has_stripped_relocs &&
        opt_hdr.has(OptionalHeader::DLL_CHARACTERISTICS::APPCONTAINER))
    {
      return error("AppContainer with stripped relocations");
    }
  } else {
    if (has_stripped_relocs) {
      return error("Relocations can't be stripped for {}", to_string(arch));
    }

    if (!opt_hdr.has(OptionalHeader::DLL_CHARACTERISTICS::DYNAMIC_BASE)) {
      return error("Missing DYNAMIC_BASE characteristic");
    }

    if (!opt_hdr.has(OptionalHeader::DLL_CHARACTERISTICS::NX_COMPAT)) {
      return error("Missing NX_COMPAT characteristic");
    }
  }

  if (section_alignment >= DEFAULT_PAGE_SIZE && sizeof_headers == 0) {
    return error("OptionalHeader.sizeof_headers is null");
  }

  if (file_alignment == 0) {
    return error("File alignment can't be null");
  }

  if (const auto fa = file_alignment; (fa & (fa - 1)) != 0) {
    return error("File alignment must be a power of 2");
  }

  if (section_alignment == 0) {
    return error("Section alignment can't be null");
  }

  if (const auto sa = section_alignment; (sa & (sa - 1)) != 0) {
    return error("Section alignment must be a power of 2");
  }

  if (section_alignment < file_alignment) {
    return error("Section alignment must be larger than file alignment");
  }

  // `MiBuildImageControlArea` rejects these images when it creates the image
  // section of a driver with HVCI
  if (section_alignment < DEFAULT_PAGE_SIZE && hvci) {
    return error("Section alignment must be at least a page with HVCI: {:#x}",
                 section_alignment);
  }

  if (section_alignment < DEFAULT_PAGE_SIZE && !is_legacy_arch()) {
    return error("Section alignment must be at least a page for {}",
                 to_string(arch));
  }

  if ((file_alignment & 0x1ff) != 0 && file_alignment != section_alignment) {
    return error("Bad consistency between file/section alignment");
  }

  if (opt_hdr.sizeof_image() > MAX_SIZEOF_IMAGE) {
    return error("Image is too big");
  }

  if (sizeof_headers >= opt_hdr.sizeof_image()) {
    return error("Size of Headers must be smaller than the image size");
  }

  if ((opt_hdr.imagebase() & 0xffff) != 0) {
    return error("Image base is not correctly aligned");
  }

  if (is_pe64() && runs_on_arm64() && must_be_relocatable() &&
      opt_hdr.imagebase() < MIN_ARM64_IMAGEBASE)
  {
    return error("Image base must be at least 4 GiB on ARM64: {:#x}",
                 opt_hdr.imagebase());
  }

  return true;
}

// `MiCreateImageFileMap` rejects a PE binary whose section table ends after the
// file or after `SizeOfImage`
bool LayoutChecker::check_section_table() {
  const Header& hdr = pe.header();

  const uint64_t section_table_end =
      uint64_t{e_lfanew} + sizeof(details::pe_header) +
      hdr.sizeof_optional_header() +
      hdr.numberof_sections() * sizeof(details::pe_section);

  if (section_table_end > filesz) {
    return error("The section table is beyond the file size");
  }

  if (section_table_end > pe.optional_header().sizeof_image()) {
    return error("The section table is beyond the image size");
  }

  return true;
}

bool LayoutChecker::check_unaligned_sections() {
  for (const Section& section : pe.sections()) {
    const uint32_t offset = section.pointerto_raw_data();
    const uint32_t vsize = section.virtual_size() != 0 ? section.virtual_size() :
                                                         section.sizeof_raw_data();

    if (offset + section.sizeof_raw_data() < offset) {
      return error("Section overflow");
    }

    if (section.virtual_address() != offset || section.sizeof_raw_data() < vsize) {
      return error("Section size mismatch");
    }
  }

  return true;
}

bool LayoutChecker::check_sections() {
  if (section_alignment < DEFAULT_PAGE_SIZE) {
    return check_unaligned_sections();
  }

  const auto sections = pe.sections();
  if (sections.empty()) {
    return error("No sections");
  }

  const uint64_t sizeof_image = pe.optional_header().sizeof_image();
  const uint32_t file_alignment_mask = file_alignment - 1;
  uint32_t nb_pages =
      (sizeof_image >> 12) + ((sizeof_image & (DEFAULT_PAGE_SIZE - 1)) != 0);
  uint32_t nb_sec_pages =
      align(sizeof_headers, section_alignment) / DEFAULT_PAGE_SIZE;

  if (nb_sec_pages > nb_pages) {
    return error("Invalid number of pages");
  }

  nb_pages -= nb_sec_pages;
  uint64_t next_va = uint64_t{nb_sec_pages} * DEFAULT_PAGE_SIZE;

  for (size_t i = 0; i < sections.size(); ++i) {
    const Section& section = sections[i];

    uint32_t offset =
        section.sizeof_raw_data() != 0 ? section.pointerto_raw_data() : 0;
    uint32_t vsize = section.virtual_size() != 0 ? section.virtual_size() :
                                                   section.sizeof_raw_data();

    if (offset + section.sizeof_raw_data() < offset) {
      return error("Section overflow");
    }

    if (next_va != section.virtual_address()) {
      return error("Invalid section virtual address");
    }

    if ((next_va + vsize) <= next_va) {
      return error("Invalid section vsize");
    }

    if ((vsize + (section_alignment - 1)) <= vsize) {
      return error("Invalid section vsize");
    }

    nb_sec_pages = align(vsize, section_alignment) / DEFAULT_PAGE_SIZE;
    if (nb_sec_pages > nb_pages) {
      return error("Invalid section vsize");
    }

    nb_pages -= nb_sec_pages;

    if (((offset + section.sizeof_raw_data() + file_alignment_mask) &
         ~file_alignment_mask) < offset)
    {
      return error("Invalid section raw size");
    }

    const bool is_last_section = i == (sections.size() - 1);

    if (is_last_section && section.sizeof_raw_data() != 0) {
      if (section.pointerto_raw_data() + section.sizeof_raw_data() >
          pe.original_size())
      {
        return error("File is cut");
      }
    }

    next_va += uint64_t{nb_sec_pages} * DEFAULT_PAGE_SIZE;
  }

  return true;
}

bool LayoutChecker::check_code_integrity() {
  if (section_alignment - e_lfanew <= e_lfanew) {
    return error("{}:{}", __FUNCTION__, __LINE__);
  }

  const size_t sizeof_nt_headers =
      sizeof(details::pe_header) + sizeof(details::pe32_optional_header);
  if ((e_lfanew + sizeof_nt_headers) > section_alignment) {
    return error("{}:{}", __FUNCTION__, __LINE__);
  }

  if (pe.optional_header().sizeof_headers() == 0 ||
      pe.optional_header().sizeof_headers() > pe.original_size())
  {
    return error("{}:{}", __FUNCTION__, __LINE__);
  }

  if (file_alignment == 0 || (file_alignment & (file_alignment - 1)) != 0) {
    return error("{}:{}", __FUNCTION__, __LINE__);
  }

  if ((section_alignment & (section_alignment - 1)) != 0) {
    return error("{}:{}", __FUNCTION__, __LINE__);
  }

  if (file_alignment > section_alignment) {
    return error("{}:{}", __FUNCTION__, __LINE__);
  }

  if ((file_alignment & (0x200 - 1)) != 0 && file_alignment != section_alignment) {
    return error("{}:{}", __FUNCTION__, __LINE__);
  }

  uint64_t end_of_raw = e_lfanew + sizeof(details::pe_header) +
                        pe.header().sizeof_optional_header() +
                        pe.sections().size() * sizeof(details::pe_section);

  if (end_of_raw >= DEFAULT_PAGE_SIZE) {
    return error("{}:{}", __FUNCTION__, __LINE__);
  }

  for (const Section& sec : pe.sections()) {
    if (pe.type() == LIEF::PE::PE_TYPE::PE32_PLUS) {
      if (sec.pointerto_raw_data() != 0 && sec.sizeof_raw_data() != 0 &&
          sec.pointerto_raw_data() < pe.optional_header().sizeof_headers())
      {
        return error("{}:{}", __FUNCTION__, __LINE__);
      }
    }

    if (sec.pointerto_raw_data() != 0 && sec.pointerto_raw_data() < end_of_raw) {
      return error("{}:{}", __FUNCTION__, __LINE__);
    }

    if ((sec.pointerto_raw_data() + sec.sizeof_raw_data()) <
        sec.pointerto_raw_data())
    {
      return error("{}:{}", __FUNCTION__, __LINE__);
    }

    if ((sec.pointerto_raw_data() + sec.sizeof_raw_data()) > pe.original_size()) {
      return error("{}:{}", __FUNCTION__, __LINE__);
    }

    if ((sec.virtual_address() + sec.sizeof_raw_data() - 1) <
        sec.sizeof_raw_data())
    {
      return error("{}:{}", __FUNCTION__, __LINE__);
    }

    if (sec.sizeof_raw_data() != 0) {
      end_of_raw = std::max<uint64_t>(end_of_raw, sec.pointerto_raw_data() +
                                                      sec.sizeof_raw_data());
    }
  }
  return true;
}

bool LayoutChecker::check_guard_table(const LoadConfiguration& config,
                                      const char* name, uint64_t table,
                                      uint32_t count) {
  const uint64_t imagebase = pe.optional_header().imagebase();
  const uint32_t entry_size =
      sizeof(uint32_t) + (config.guard_flags().value_or(0) >> 28);

  if (table < imagebase) {
    return error("{} is below the image base: {:#x}", name, table);
  }

  if (count == 0) {
    return error("{} is empty", name);
  }

  if (count >= std::numeric_limits<uint32_t>::max() / entry_size) {
    return error("{} has too many entries: {}", name, count);
  }

  if ((table - imagebase) + uint64_t{entry_size} * count >
      pe.optional_header().sizeof_image())
  {
    return error("{} is beyond the image size: {:#x}", name, table);
  }

  return true;
}

bool LayoutChecker::check_guard_tables(const LoadConfiguration& config) {
  using IMAGE_GUARD = LoadConfiguration::IMAGE_GUARD;
  using guard_function_t = LoadConfiguration::guard_function_t;

  const uint64_t function_table = config.guard_cf_function_table().value_or(0);
  if (!config.has(IMAGE_GUARD::CF_FUNCTION_TABLE_PRESENT) || function_table == 0) {
    return true;
  }

  if (!check_guard_table(config, "Guard CF function table", function_table,
                         uint32_t(config.guard_cf_function_count().value_or(0))))
  {
    return false;
  }

  uint32_t previous_rva = 0;
  for (const guard_function_t& function : config.guard_cf_functions()) {
    if (function.rva >= mapped_size()) {
      return error("Guard CF function {:#x} is beyond the image size",
                   function.rva);
    }

    if (function.rva < previous_rva) {
      return error("Guard CF function table is not sorted: {:#x} follows {:#x}",
                   function.rva, previous_rva);
    }

    previous_rva = function.rva;
  }

  const uint64_t iat_entry_table =
      config.guard_address_taken_iat_entry_table().value_or(0);

  if (!config.has(IMAGE_GUARD::CF_EXPORT_SUPPRESSION_INFO_PRESENT) ||
      iat_entry_table == 0)
  {
    return true;
  }

  return check_guard_table(
      config, "Guard address taken IAT entry table", iat_entry_table,
      uint32_t(config.guard_address_taken_iat_entry_count().value_or(0))
  );
}

bool LayoutChecker::check_dynamic_relocation_table(
    const LoadConfiguration& config
) {
  static constexpr uint32_t SIZEOF_TABLE_HEADER = 2 * sizeof(uint32_t);

  const uint16_t section = config.dynamic_value_reloctable_section().value_or(0);
  const uint64_t table = config.dynamic_value_reloc_table().value_or(0);

  if (section == 0 && table == 0) {
    return true;
  }

  auto rva = uint32_t(table - pe.optional_header().imagebase());
  if (section > 0) {
    auto sections = pe.sections();
    if (section > sections.size()) {
      return error("Dynamic value relocation table invalid section index: {}",
                   section);
    }
    rva = sections[section - 1].virtual_address() +
          config.dynamic_value_reloctable_offset().value_or(0);
  }

  if (uint64_t{rva} + SIZEOF_TABLE_HEADER > mapped_size()) {
    return error("Dynamic value relocation table is beyond the image size: "
                 "RVA={:#x}",
                 rva);
  }

  const uint32_t size =
      pe.get_int_from_virtual_address<uint32_t>(rva + sizeof(uint32_t),
                                                Binary::VA_TYPES::RVA)
          .value_or(0);

  if (uint64_t{rva} + SIZEOF_TABLE_HEADER + size > mapped_size()) {
    return error("Dynamic value relocation table ends after the image: "
                 "RVA={:#x}, Size={:#x}",
                 rva, size);
  }

  return true;
}

bool LayoutChecker::check_hybrid_metadata(const CHPEMetadataARM64& metadata) {
  using range_entry_t = CHPEMetadataARM64::range_entry_t;

  static constexpr uint32_t MAX_CODE_MAP_COUNT = 0x1fffffff;
  static constexpr uint32_t SIZEOF_RANGE = 2 * sizeof(uint32_t);

  const uint32_t count = metadata.code_map_count();

  if (count == 0 || count > MAX_CODE_MAP_COUNT) {
    return error("Hybrid metadata: invalid code map count: {}", count);
  }

  if (metadata.code_map() + uint64_t{count} * SIZEOF_RANGE > mapped_size()) {
    return error("Hybrid metadata: the code map is beyond the image size");
  }

  if (metadata.alternate_entry_point() + uint64_t{sizeof(uint32_t)} >
      mapped_size())
  {
    return error("Hybrid metadata: the alternate entry point is beyond the "
                 "image size");
  }

  const auto ranges = metadata.code_ranges();

  const bool has_arm64ec_code =
      std::any_of(ranges.begin(), ranges.end(), [](const range_entry_t& range) {
        return range.type() == range_entry_t::TYPE::ARM64EC;
      });

  if (!has_arm64ec_code) {
    return true;
  }

  uint64_t previous_end = 0;
  for (const range_entry_t& range : ranges) {
    const uint64_t start = align_down(range.start_offset, DEFAULT_PAGE_SIZE);
    const uint64_t end = start + range.length;

    if (start < previous_end) {
      return error("Hybrid metadata: the code range {:#x} is not sorted",
                   range.start());
    }

    if (range.length == 0) {
      return error("Hybrid metadata: the code range {:#x} is empty",
                   range.start());
    }

    if (end > mapped_size()) {
      return error("Hybrid metadata: the code range {:#x} is beyond the image "
                   "size",
                   range.start());
    }

    previous_end = end;
  }

  return true;
}

bool LayoutChecker::check_load_config() {
  const LoadConfiguration* config = pe.load_configuration();
  if (config == nullptr) {
    return true;
  }

  if (const uint16_t section =
          config->dynamic_value_reloctable_section().value_or(0);
      section > pe.sections().size())
  {
    return error("Dynamic value relocation table: section #{} does not exist",
                 section);
  }

  if (is_relocated_by_kernel()) {
    if (!check_guard_tables(*config)) {
      return false;
    }

    if (is_pe64() && !check_dynamic_relocation_table(*config)) {
      return false;
    }

    const CHPEMetadata* chpe_metadata = config->chpe_metadata();
    const CHPEMetadataARM64* hybrid_metadata = nullptr;
    if (chpe_metadata != nullptr) {
      hybrid_metadata = chpe_metadata->as<CHPEMetadataARM64>();
    }

    if (is_pe64() && hybrid_metadata != nullptr &&
        !check_hybrid_metadata(*hybrid_metadata))
    {
      return false;
    }
  }

  if (!contains(config->security_cookie())) {
    return error("Security cookie out of range: {:#010x} ([{:#010x}, {:#010x}])",
                 config->security_cookie(), vaddr_start, vaddr_end);
  }

  if (!contains(config->lock_prefix_table())) {
    return error("Lock prefix table out of range: {:#010x} ([{:#010x}, {:#010x}])",
                 config->lock_prefix_table(), vaddr_start, vaddr_end);
  }

  if (!contains(config->se_handler_table())) {
    return error("SE handler table out of range: {:#010x} ([{:#010x}, {:#010x}])",
                 config->se_handler_table().value_or(0), vaddr_start, vaddr_end);
  }

  if (!contains(config->guard_cf_check_function_pointer())) {
    return error("Guard CF check function pointer out of range: {:#010x} "
                 "([{:#010x}, {:#010x}])",
                 config->guard_cf_check_function_pointer().value_or(0),
                 vaddr_start, vaddr_end);
  }

  if (!contains(config->guard_cf_dispatch_function_pointer())) {
    return error("Guard CF dispatch function pointer out of range: {:#010x} "
                 "([{:#010x}, {:#010x}])",
                 config->guard_cf_dispatch_function_pointer().value_or(0),
                 vaddr_start, vaddr_end);
  }

  if (!contains(config->guard_address_taken_iat_entry_table())) {
    return error("Guard address taken IAT entry table out of range: {:#010x} "
                 "([{:#010x}, {:#010x}])",
                 config->guard_address_taken_iat_entry_table().value_or(0),
                 vaddr_start, vaddr_end);
  }

  if (!contains(config->guard_long_jump_target_table())) {
    return error("Guard long jump target table out of range: {:#010x} ([{:#010x}, "
                 "{:#010x}])",
                 config->guard_long_jump_target_table().value_or(0), vaddr_start,
                 vaddr_end);
  }

  if (!contains(config->dynamic_value_reloc_table())) {
    return error(
        "Dynamic value reloc table out of range: {:#010x} ([{:#010x}, {:#010x}])",
        config->dynamic_value_reloc_table().value_or(0), vaddr_start, vaddr_end
    );
  }

  if (!contains(config->hybrid_metadata_pointer())) {
    return error(
        "Hybrid metadata pointer out of range: {:#010x} ([{:#010x}, {:#010x}])",
        config->hybrid_metadata_pointer().value_or(0), vaddr_start, vaddr_end
    );
  }

  if (!contains(config->guard_rf_failure_routine())) {
    return error(
        "Guard RF failure routine out of range: {:#010x} ([{:#010x}, {:#010x}])",
        config->guard_rf_failure_routine().value_or(0), vaddr_start, vaddr_end
    );
  }

  if (!contains(config->guard_rf_failure_routine_function_pointer())) {
    return error("Guard RF failure routine function pointer out of range: "
                 "{:#010x} ([{:#010x}, {:#010x}])",
                 config->guard_rf_failure_routine_function_pointer().value_or(0),
                 vaddr_start, vaddr_end);
  }

  if (!contains(config->guard_rf_verify_stackpointer_function_pointer())) {
    return error(
        "Guard RF verify stack pointer function pointer out of range: {:#010x} "
        "([{:#010x}, {:#010x}])",
        config->guard_rf_verify_stackpointer_function_pointer().value_or(0),
        vaddr_start, vaddr_end
    );
  }

  if (!contains(config->enclave_configuration_ptr())) {
    return error("Enclave configuration pointer out of range: {:#010x} "
                 "([{:#010x}, {:#010x}])",
                 config->enclave_configuration_ptr().value_or(0), vaddr_start,
                 vaddr_end);
  }

  if (!contains(config->volatile_metadata_pointer())) {
    return error(
        "Volatile metadata pointer out of range: {:#010x} ([{:#010x}, {:#010x}])",
        config->volatile_metadata_pointer().value_or(0), vaddr_start, vaddr_end
    );
  }

  if (!contains(config->guard_eh_continuation_table())) {
    return error("Guard EH continuation table out of range: {:#010x} ([{:#010x}, "
                 "{:#010x}])",
                 config->guard_eh_continuation_table().value_or(0), vaddr_start,
                 vaddr_end);
  }

  if (!contains(config->guard_xfg_check_function_pointer())) {
    return error("Guard XFG check function pointer out of range: {:#010x} "
                 "([{:#010x}, {:#010x}])",
                 config->guard_xfg_check_function_pointer().value_or(0),
                 vaddr_start, vaddr_end);
  }

  if (!contains(config->guard_xfg_dispatch_function_pointer())) {
    return error("Guard XFG dispatch function pointer out of range: {:#010x} "
                 "([{:#010x}, {:#010x}])",
                 config->guard_xfg_dispatch_function_pointer().value_or(0),
                 vaddr_start, vaddr_end);
  }

  if (!contains(config->guard_xfg_table_dispatch_function_pointer())) {
    return error("Guard XFG table dispatch function pointer out of range: "
                 "{:#010x} ([{:#010x}, {:#010x}])",
                 config->guard_xfg_table_dispatch_function_pointer().value_or(0),
                 vaddr_start, vaddr_end);
  }

  if (!contains(config->cast_guard_os_determined_failure_mode())) {
    return error("Cast guard OS determined failure mode out of range: {:#010x} "
                 "([{:#010x}, {:#010x}])",
                 config->cast_guard_os_determined_failure_mode().value_or(0),
                 vaddr_start, vaddr_end);
  }

  if (!contains(config->guard_memcpy_function_pointer())) {
    return error("Guard memcpy function pointer out of range: {:#010x} "
                 "([{:#010x}, {:#010x}])",
                 config->guard_memcpy_function_pointer().value_or(0), vaddr_start,
                 vaddr_end);
  }

  if (!contains(config->uma_function_pointers())) {
    return error(
        "UMA function pointers out of range: {:#010x} ([{:#010x}, {:#010x}])",
        config->uma_function_pointers().value_or(0), vaddr_start, vaddr_end
    );
  }

  return true;
}

bool LayoutChecker::check_imports() {
  auto imports = pe.imports();
  if (imports.empty()) {
    return true;
  }

  const DataDirectory* iat_dir = pe.iat_dir();
  if (iat_dir == nullptr) {
    return true;
  }

  for (const Import& imp : imports) {
    for (const ImportEntry& entry : imp.entries()) {
      const uint32_t iat_address = entry.iat_address(); // RVA
      const std::string entry_name = format_entry_name(entry);
      // 2-byte alignment seems sufficient
      if (iat_address % sizeof(uint16_t) != 0) {
        return error("{}:{} IAT is wrongly aligned: {:#010x}", imp.name(),
                     entry_name, entry.iat_address());
      }

      if (iat_dir->RVA() == 0 || iat_dir->size() == 0) {
        return error("IAT directory is not set");
      }

      const uint32_t iat_dir_start = iat_dir->RVA();
      const uint32_t iat_dir_end = iat_dir_start + iat_dir->size();

      if (iat_dir_start <= iat_address && iat_address < iat_dir_end) {
        const Section* section = pe.section_from_rva(iat_address);
        if (section == nullptr) {
          return error("Can't find section associated with the IAT "
                       "address: {:#010x}",
                       iat_address);
        }
        /* Not a requirement (even though most of the PE have it)
         * if
         * (!section->has_characteristic(Section::CHARACTERISTICS::CNT_INITIALIZED_DATA))
         * { return error(R"err(
         *     {}:{} IAT: {:#010x} -- Missing CNT_INITIALIZED_DATA in the pointed
         * section ('{}') )err", imp.name(), entry_name, iat_address,
         * section->name());
         * }
         */

        if (!section->has_characteristic(Section::CHARACTERISTICS::MEM_READ)) {
          return error(R"err(
            {}:{} IAT: {:#010x} -- Missing MEM_READ in the pointed section ('{}')
          )err",
                       imp.name(), entry_name, iat_address, section->name());
        }
      } else {
        const Section* section = pe.section_from_rva(iat_address);
        if (section == nullptr) {
          return error("Can't find section associated with the IAT "
                       "address: {:#010x}",
                       iat_address);
        }
        /*
         * if
         * (!section->has_characteristic(Section::CHARACTERISTICS::CNT_INITIALIZED_DATA))
         * { return error(R"err(
         *     {}:{} IAT: {:#010x} -- Missing CNT_INITIALIZED_DATA in the pointed
         * section ('{}') )err", imp.name(), entry_name, iat_address,
         * section->name());
         * }
         */

        if (!section->has_characteristic(Section::CHARACTERISTICS::MEM_READ)) {
          return error(R"err(
            {}:{} IAT: {:#010x} -- Missing MEM_READ in the pointed section ('{}')
          )err",
                       imp.name(), entry_name, iat_address, section->name());
        }

        if (!section->has_characteristic(Section::CHARACTERISTICS::MEM_WRITE)) {
          return error(R"err(
            {}:{} IAT: {:#010x} -- Missing MEM_WRITE in the pointed section ('{}')
          )err",
                       imp.name(), entry_name, iat_address, section->name());
        }

        if (!section->has_characteristic(Section::CHARACTERISTICS::CNT_CODE)) {
          return error(R"err(
            {}:{} IAT: {:#010x} -- Missing CNT_CODE in the pointed section ('{}')
          )err",
                       imp.name(), entry_name, iat_address, section->name());
        }
      }
    }
  }
  return true;
}

// `MiValidateStrongCodeDriverImage`: with HVCI, the kernel rejects a driver
// whose code could be modified or would not entirely come from the file
bool LayoutChecker::check_strong_code() {
  for (const Section& section : pe.sections()) {
    if (!section.has_characteristic(Section::CHARACTERISTICS::MEM_EXECUTE)) {
      continue;
    }

    const bool is_discardable = section.is_discardable();
    if (section.has_characteristic(Section::CHARACTERISTICS::MEM_WRITE) &&
        !is_discardable)
    {
      return error("Section '{}' is both writable and executable", section.name());
    }

    const uint32_t raw_size = section.sizeof_raw_data();
    const bool larger_memory_page =
        align(raw_size, DEFAULT_PAGE_SIZE) <
        align(section.virtual_size(), DEFAULT_PAGE_SIZE);

    if (larger_memory_page && (raw_size != 0 || !is_discardable)) {
      return error("Executable section '{}' has more pages in memory than in "
                   "the file: SizeOfRawData={:#x}, VirtualSize={:#x}",
                   section.name(), raw_size, section.virtual_size());
    }
  }
  return true;
}

// `MiSetImportTableProtection`: the kernel makes the import address table
// writable while it resolves the imports of a driver
bool LayoutChecker::check_driver_imports() {
  const DataDirectory* iat_dir = pe.iat_dir();
  if (iat_dir != nullptr && iat_dir->RVA() != 0 && iat_dir->size() != 0) {
    return check_driver_iat(*iat_dir);
  }
  return check_driver_thunks();
}

bool LayoutChecker::check_driver_iat(const DataDirectory& iat_dir) {
  const uint64_t iat_start = iat_dir.RVA();
  const uint64_t iat_end = iat_start + iat_dir.size();

  if (iat_end > pe.optional_header().sizeof_image()) {
    return error("IAT directory is beyond the image size: RVA={:#x}, Size={:#x}",
                 iat_dir.RVA(), iat_dir.size());
  }

  for (const Import& imp : pe.imports()) {
    // The kernel stops at the first import without a lookup table
    if (imp.import_lookup_table_rva() == 0) {
      break;
    }

    for (const ImportEntry& entry : imp.entries()) {
      if (entry.ilt_value() == 0) {
        break;
      }

      const uint64_t slot = entry.iat_address();
      if (slot < iat_start || slot + ptr_size() > iat_end) {
        return error("{}:{} IAT slot {:#010x} is outside the IAT directory "
                     "[{:#010x}, {:#010x})",
                     imp.name(), format_entry_name(entry), slot, iat_start,
                     iat_end);
      }
    }
  }

  if (!hvci) {
    return true;
  }

  if (const Section* section = find_executable_section(iat_start, iat_dir.size()))
  {
    return error("The IAT directory is in the executable section '{}'",
                 section->name());
  }
  return true;
}

// Without IAT directory, the kernel makes the address table of each import
// writable
bool LayoutChecker::check_driver_thunks() {
  const uint64_t sizeof_image = pe.optional_header().sizeof_image();

  for (const Import& imp : pe.imports()) {
    if (imp.import_lookup_table_rva() == 0) {
      break;
    }

    for (const ImportEntry& entry : imp.entries()) {
      if (entry.ilt_value() == 0) {
        break;
      }

      const uint64_t slot = entry.iat_address();
      if (slot + ptr_size() > sizeof_image) {
        return error("{}:{} IAT slot {:#010x} is beyond the image size",
                     imp.name(), format_entry_name(entry), slot);
      }

      if (!hvci) {
        continue;
      }

      if (const Section* section = find_executable_section(slot, ptr_size())) {
        return error("{}:{} IAT slot {:#010x} is in the executable section '{}'",
                     imp.name(), format_entry_name(entry), slot, section->name());
      }
    }
  }
  return true;
}

// `MiProcessKernelCfgImageLoadConfig` and `MiProcessKernelUmaImageLoadConfig`:
// with HVCI, the kernel writes the function pointers of Control Flow Guard and
// of the UMA table
bool LayoutChecker::check_driver_load_config() {
  // Number of bytes written in the UMA table (Windows build 29716)
  static constexpr uint32_t SIZEOF_UMA_FUNCTIONS = 0x150;

  const LoadConfiguration* config = pe.load_configuration();
  if (config == nullptr) {
    return true;
  }

  const uint64_t imagebase = pe.optional_header().imagebase();
  const auto check_writable = [&](const char* name, std::optional<uint64_t> va,
                                  uint64_t size) {
    if (va.value_or(0) <= imagebase) {
      return true;
    }

    if (const Section* section = find_executable_section(*va - imagebase, size)) {
      return error("{} is in the executable section '{}'", name, section->name());
    }
    return true;
  };

  return check_writable("Guard CF check function pointer",
                        config->guard_cf_check_function_pointer(), ptr_size()) &&
         check_writable("Guard CF dispatch function pointer",
                        config->guard_cf_dispatch_function_pointer(),
                        ptr_size()) &&
         check_writable("UMA function pointers", config->uma_function_pointers(),
                        SIZEOF_UMA_FUNCTIONS);
}

bool LayoutChecker::check_tls() {
  const TLS* tls = pe.tls();
  const DataDirectory* tls_dir = pe.tls_dir();

  if (tls == nullptr || tls_dir == nullptr) {
    return true;
  }
  const size_t ptr_size = this->ptr_size();
  const uint64_t imagebase = pe.optional_header().imagebase();

  const Section* tls_sec = tls_dir->section();
  if (tls_sec == nullptr) {
    return error("Missing section associated with the TLS data directory");
  }

  if (!tls_sec->has_characteristic(Section::CHARACTERISTICS::MEM_READ)) {
    return error("Missing MEM_READ for TLS section: '{}'", tls_sec->name());
  }

  if (!tls_sec->has_characteristic(Section::CHARACTERISTICS::CNT_INITIALIZED_DATA))
  {
    return error("Missing CNT_INITIALIZED_DATA for TLS section: '{}'",
                 tls_sec->name());
  }

  if (tls->addressof_index() == 0) {
    return error("Missing address of index in the TLS structure");
  }

  for (uint64_t addr : tls->callbacks()) {
    if (addr <= imagebase) {
      return error("TLS callback: {:#018x} not in imagebase range", addr);
    }
    const uint64_t rva = addr - imagebase;
    const Section* sec = pe.section_from_rva(rva);
    if (sec == nullptr) {
      return error("Can't find section associated with TLS callback: {:#018x}",
                   addr);
    }

    if (!sec->has_characteristic(Section::CHARACTERISTICS::MEM_READ)) {
      return error("Missing MEM_READ for TLS callback: {:#018x} ('{}')", addr,
                   sec->name());
    }

    if (!sec->has_characteristic(Section::CHARACTERISTICS::MEM_EXECUTE)) {
      return error("Missing MEM_EXECUTE for TLS callback: {:#018x} ('{}')", addr,
                   sec->name());
    }
  }

  const uint64_t addr_cbk = tls->addressof_callbacks();
  int64_t addr_cbk_rva = addr_cbk - imagebase;

  if (addr_cbk > 0 && addr_cbk_rva < 0) {
    return error("TLS's address of callbacks should be a VA. Addr={:#08x}, "
                 "Imagebase={:#018x}",
                 addr_cbk, imagebase);
  }

  // If the binary is pie, make sure it has relocations for the TLS structures
  if (pe.is_pie()) {
    auto relocations = pe.relocations();
    if (relocations.empty()) {
      return error("Missing relocations for the TLS structures");
    }

    const size_t nb_cbk = tls->callbacks().size();

    uint32_t tls_hdr_start = tls_dir->RVA();
    uint32_t tls_hdr_end = tls_hdr_start + tls_dir->size();

    uint32_t tls_cbk_start = addr_cbk_rva;
    uint32_t tls_cbk_end = addr_cbk_rva + nb_cbk * ptr_size;

    size_t nb_hdr_reloc = 0;
    size_t nb_cbk_reloc = 0;

    for (const Relocation& R : relocations) {
      for (const RelocationEntry& E : R.entries()) {
        const uint64_t addr = E.address();
        if (tls_hdr_start <= addr && addr < tls_hdr_end) {
          ++nb_hdr_reloc;
        }

        if (tls_cbk_start <= addr && addr < tls_cbk_end) {
          ++nb_cbk_reloc;
        }
      }
    }

    if (nb_cbk_reloc < nb_cbk) {
      return error("Expecting #{} callback relocations. Found: #{}", nb_cbk,
                   nb_cbk_reloc);
    }

    size_t expected_hdr_reloc = 0;

    expected_hdr_reloc += tls->addressof_callbacks() > 0 ? 1 : 0;
    expected_hdr_reloc += tls->addressof_raw_data().first > 0 ? 2 : 0;
    expected_hdr_reloc += tls->addressof_index() > 0 ? 1 : 0;

    if (expected_hdr_reloc > nb_hdr_reloc) {
      return error("Expecting #{} TLS header relocations. Found: #{}",
                   expected_hdr_reloc, nb_hdr_reloc);
    }
  }
  return true;
}


bool LayoutChecker::check_relocation_dir(const DataDirectory& dir) {
  if (imagebase_offset() % ptr_size() != 0) {
    return error("OptionalHeader.imagebase can't be relocated: its offset "
                 "({:#x}) is not aligned",
                 imagebase_offset());
  }

  if ((dir.RVA() == 0) != (dir.size() == 0)) {
    return error("Inconsistent relocation data directory: RVA={:#x}, "
                 "Size={:#x}",
                 dir.RVA(), dir.size());
  }

  if (uint64_t{dir.RVA()} + dir.size() > mapped_size()) {
    return error("Relocation data directory is beyond the image size");
  }

  return true;
}

bool LayoutChecker::check_relocations() {
  auto relocations = pe.relocations();
  const DataDirectory* reloc_dir = pe.relocation_dir();

  if (reloc_dir == nullptr) {
    if (relocations.empty()) {
      return true;
    }
    return error("Missing relocation data directory");
  }

  const bool is_mandatory = must_be_relocatable();

  if (is_mandatory && !check_relocation_dir(*reloc_dir)) {
    return false;
  }

  if (relocations.empty() && !is_mandatory) {
    return true;
  }

  const uint64_t vsize = pe.virtual_size();

  const uint64_t size = reloc_dir->size();
  uint64_t computed_size = 0;
  uint64_t next_page = 0;

  for (const Relocation& R : relocations) {
    if (R.block_size() % sizeof(uint16_t) != 0) {
      return error("Relocation block {:#x} is not correctly aligned",
                   R.virtual_address());
    }

    if (R.virtual_address() > vsize) {
      return error("Relocation block {:#x} is beyond the binary virtual size",
                   R.virtual_address());
    }

    if (R.entries().size() !=
        (R.block_size() - sizeof(details::pe_base_relocation_block)) /
            sizeof(uint16_t))
    {
      return error("Relocation block {:#x} is corrupted", R.virtual_address());
    }

    if (is_mandatory) {
      if (R.virtual_address() < next_page) {
        return error("Relocation block {:#x} is not sorted", R.virtual_address());
      }

      if (uint64_t{R.virtual_address()} + DEFAULT_PAGE_SIZE > mapped_size()) {
        return error("Relocation block {:#x} is beyond the image size",
                     R.virtual_address());
      }

      if (!R.entries().empty()) {
        next_page =
            align_down(R.virtual_address(), DEFAULT_PAGE_SIZE) + DEFAULT_PAGE_SIZE;
      }
    }

    if (is_mandatory && runs_on_arm64()) {
      const bool is_trailer = computed_size + R.block_size() == size;

      if (R.virtual_address() % DEFAULT_PAGE_SIZE != 0) {
        return error("Relocation block {:#x} is not aligned on a page",
                     R.virtual_address());
      }

      if (R.entries().empty() && !is_trailer) {
        return error("Relocation block {:#x} is empty", R.virtual_address());
      }
    }

    computed_size += R.block_size();

    for (const RelocationEntry& E : R.entries()) {
      if (E.address() > vsize) {
        return error("Relocation {:#x} is beyond the binary virtual size",
                     E.address());
      }
    }
  }


  if (computed_size != size &&
      computed_size + sizeof(details::pe_base_relocation_block) != size)
  {
    return error("Size mismatch. DataDirectory={:#06x}, Computed={:#06x}", size,
                 computed_size);
  }

  return true;
}

bool check_layout(const Binary& bin, std::string* error_info, LAYOUT_MODE mode,
                  bool hvci) {
  LayoutChecker checker(bin, mode, hvci);
  if (!checker.check()) {
    if (error_info != nullptr) {
      *error_info = checker.get_error();
    }
    return false;
  }
  return true;
}
}
