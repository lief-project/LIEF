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
#include <type_traits>
#include <cstdint>
#include <memory>
#include <sstream> // IWYU pragma: keep
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "LIEF/COFF/AuxiliarySymbol.hpp"
#include "LIEF/COFF/Binary.hpp"
#include "LIEF/COFF/Parser.hpp"
#include "LIEF/COFF/Symbol.hpp"
#include "LIEF/PE/Binary.hpp"
#include "LIEF/PE/CodeIntegrity.hpp"
#include "LIEF/PE/DataDirectory.hpp"
#include "LIEF/PE/DelayImport.hpp"
#include "LIEF/PE/EnumToString.hpp"
#include "LIEF/PE/Export.hpp"
#include "LIEF/PE/Import.hpp"
#include "LIEF/PE/LoadConfigurations.hpp"
#include "LIEF/PE/LoadConfigurations/DynamicRelocation/FunctionOverrideInfo.hpp"
#include "LIEF/PE/Parser.hpp"
#include "LIEF/PE/ParserConfig.hpp"
#include "LIEF/PE/Relocation.hpp"
#include "LIEF/PE/RelocationEntry.hpp"
#include "LIEF/PE/ResourceData.hpp"
#include "LIEF/PE/ResourceDirectory.hpp"
#include "LIEF/PE/ResourceNode.hpp"
#include "LIEF/PE/Section.hpp"
#include "LIEF/PE/debug/CodeViewPDB.hpp"
#include "LIEF/PE/debug/Debug.hpp"
#include "LIEF/PE/debug/ExDllCharacteristics.hpp"
#include "LIEF/PE/debug/FPO.hpp"
#include "LIEF/PE/debug/PDBChecksum.hpp"
#include "LIEF/PE/debug/Pogo.hpp"
#include "LIEF/PE/debug/Repro.hpp"
#include "LIEF/PE/signature/RsaInfo.hpp"
#include "LIEF/PE/signature/Signature.hpp"
#include "LIEF/hash.hpp"

#include "utils.hpp"

using namespace LIEF;
using namespace std::string_literals;
using Catch::Matchers::Equals;

TEST_CASE("lief.test.pe", "[lief][test][pe]") {
  SECTION("parser") {
    auto pe = PE::Parser::parse("/does/not/exists");
    CHECK(pe == nullptr);
  }

  SECTION("ptr_size") {
    auto [sample, expected] = GENERATE(table<std::string, uint8_t>({
        {"PE32_x86_binary_HelloWorld.exe", 4},
        {"PE64_x86-64_binary_HelloWorld.exe", 8},
    }));
    CAPTURE(sample);
    auto pe = PE::Parser::parse(test::get_pe_sample(sample));
    REQUIRE(pe != nullptr);
    CHECK(pe->ptr_size() == expected);
  }

  SECTION("hash") {
    std::string path =
        test::get_sample("PE", "PE64_x86-64_binary_mfc-application.exe");
    std::unique_ptr<PE::Binary> lhs = PE::Parser::parse(path);
    std::unique_ptr<PE::Binary> rhs = PE::Parser::parse(path);
    CHECK(LIEF::hash(*lhs) == LIEF::hash(*rhs));
  }

  SECTION("copy-relocation") {
    using PE::RelocationEntry;
    static constexpr uint32_t RVA = 0x1000;
    static constexpr uint16_t POSITION = 8;

    const auto check_owner = [](const PE::Relocation& block) {
      REQUIRE(block.entries().size() == 1);
      CHECK(block.entries()[0].address() == RVA + POSITION);
    };

    auto block = std::make_unique<PE::Relocation>(RVA);
    block->add_entry(RelocationEntry(POSITION,
                                     RelocationEntry::BASE_TYPES::DIR64));
    check_owner(*block);

    // The entries must refer to the block that owns them
    PE::Relocation moved = std::move(*block);
    block.reset();
    check_owner(moved);

    PE::Relocation assigned;
    assigned = moved;
    check_owner(assigned);
    assigned = std::move(moved);
    check_owner(assigned);

    PE::Relocation swapped(0x2000);
    swapped.add_entry(RelocationEntry(4, RelocationEntry::BASE_TYPES::DIR64));
    swapped.swap(assigned);
    check_owner(swapped);
    REQUIRE(assigned.entries().size() == 1);
    CHECK(assigned.entries()[0].address() == 0x2004);

    std::vector<PE::Relocation> blocks;
    blocks.reserve(4);
    for (size_t i = 0; i < 4; ++i) {
      blocks.push_back(swapped);
    }
    for (const PE::Relocation& element : blocks) {
      check_owner(element);
    }
  }

  SECTION("copy-relocation-entry") {
    using PE::RelocationEntry;
    static constexpr auto TYPE = RelocationEntry::BASE_TYPES::DIR64;

    PE::Relocation block(0x1000);
    PE::Relocation other(0x2000);
    RelocationEntry& entry = block.add_entry(RelocationEntry(4, TYPE));
    RelocationEntry& other_entry = other.add_entry(RelocationEntry(8, TYPE));

    // The entries must refer to the block that owns them
    entry = other_entry;
    CHECK(entry.address() == 0x1008);
    entry = RelocationEntry(16, TYPE);
    CHECK(entry.address() == 0x1010);

    entry.swap(other_entry);
    CHECK(entry.address() == 0x1008);
    CHECK(other_entry.address() == 0x2010);

    const RelocationEntry moved = std::move(other_entry);
    CHECK(moved.address() == 0x10);
  }

  SECTION("copy-resources") {
    PE::ResourceDirectory root(1);
    PE::ResourceDirectory directory(2);
    PE::ResourceData data(std::vector<uint8_t>{1, 2, 3}, /*code_page=*/4);
    directory.add_child(data);
    root.add_child(directory);
    root.add_child(directory);
    REQUIRE(root.childs().size() == 2);

    // The children are replaced, even if the source is one of them
    root = static_cast<const PE::ResourceDirectory&>(root.childs()[0]);
    CHECK(root.id() == 2);
    REQUIRE(root.childs().size() == 1);
    REQUIRE(root.childs()[0].is_data());

    PE::ResourceData copy;
    copy = static_cast<const PE::ResourceData&>(root.childs()[0]);
    CHECK(copy.code_page() == 4);
    CHECK(copy.content().size() == 3);

    const std::string path = test::get_sample("PE", "chnginbx.exe");
    std::unique_ptr<PE::Binary> bin = PE::Parser::parse(path);
    REQUIRE(bin != nullptr);
    REQUIRE(bin->resources() != nullptr);
    REQUIRE(bin->resources()->is_directory());
    const auto& resources =
        static_cast<const PE::ResourceDirectory&>(*bin->resources());
    CHECK(resources.major_version() == 4);
    CHECK(resources.minor_version() == 0);

    const PE::ResourceNode& leaf = resources.childs()[0].childs()[0].childs()[0];
    REQUIRE(leaf.is_data());
    const auto& avi = static_cast<const PE::ResourceData&>(leaf);
    REQUIRE(avi.offset() != copy.offset());
    copy = avi;
    CHECK(copy.offset() == avi.offset());

    PE::ResourceDirectory swapped;
    swapped.minor_version(5);
    PE::ResourceDirectory other = resources;
    swapped.swap(other);
    CHECK(swapped == resources);
    CHECK(swapped.major_version() == 4);
    CHECK(swapped.minor_version() == 0);
    CHECK(swapped.numberof_id_entries() == resources.numberof_id_entries());
    CHECK(other.major_version() == 0);
    CHECK(other.minor_version() == 5);
  }

  SECTION("copy-load-configuration") {
    const std::string path = test::get_sample("PE", "arm64x_ImagingEngine.dll");
    std::unique_ptr<PE::Binary> bin = PE::Parser::parse(path);
    REQUIRE(bin != nullptr);
    const PE::LoadConfiguration* config = bin->load_configuration();
    REQUIRE(config != nullptr);
    REQUIRE(config->dynamic_relocations().size() == 2);

    PE::LoadConfiguration copy = *config;
    CHECK(copy.dynamic_relocations().size() == 2);
    copy = *config;
    CHECK(copy.dynamic_relocations().size() == 2);

    REQUIRE(copy.chpe_metadata() != nullptr);
    const PE::LoadConfiguration empty;
    copy = empty;
    CHECK(copy.dynamic_relocations().empty());
    CHECK(copy.chpe_metadata() == nullptr);
  }

  SECTION("copy-children") {
    // The assignment replaces the children of the target
    const auto check = [](const auto& object, const auto& nb_children) {
      auto copy = object;
      copy = object;
      CHECK(nb_children(object) > 0);
      CHECK(nb_children(copy) == nb_children(object));
    };

    PE::Import import("test.dll");
    import.add_entry("test");
    check(import, [](const PE::Import& I) { return I.entries().size(); });

    PE::Export export_table;
    export_table.add_entry("test", 0x1000);
    check(export_table, [](const PE::Export& E) { return E.entries().size(); });

    const std::string nt = test::get_sample("PE", "ntoskrnl.exe");
    std::unique_ptr<PE::Binary> bin = PE::Parser::parse(nt);
    REQUIRE(bin != nullptr);
    REQUIRE(bin->load_configuration() != nullptr);
    const auto* reloc = bin->load_configuration()
                            ->dynamic_relocations()[1]
                            .as<PE::DynamicRelocationV1>();
    REQUIRE(reloc != nullptr);
    const auto* generic = reloc->fixups()->as<PE::DynamicFixupGeneric>();
    REQUIRE(generic != nullptr);
    check(*generic,
          [](const PE::DynamicFixupGeneric& F) { return F.relocations().size(); });

    PE::DynamicRelocationV1 target = *reloc;
    const PE::DynamicRelocationV1 empty;
    target = empty;
    CHECK(target.fixups() == nullptr);

    const std::string sys = test::get_sample("PE", "winsetupmon.sys");
    bin = PE::Parser::parse(sys);
    REQUIRE(bin != nullptr);
    REQUIRE(bin->load_configuration() != nullptr);
    const auto* func_override = bin->load_configuration()
                                    ->dynamic_relocations()[0]
                                    .fixups()
                                    ->as<PE::FunctionOverride>();
    REQUIRE(func_override != nullptr);
    check(*func_override, [](const PE::FunctionOverride& F) {
      return F.func_overriding_info().size();
    });
    check(func_override->func_overriding_info()[0],
          [](const PE::FunctionOverrideInfo& I) {
            return I.relocations().size();
          });

    const std::string obj = test::get_sample("COFF", "arm64_debug_cl.obj");
    std::unique_ptr<COFF::Binary> coff = COFF::Parser::parse(obj);
    REQUIRE(coff != nullptr);
    check(coff->symbols()[2],
          [](const COFF::Symbol& S) { return S.auxiliary_symbols().size(); });
  }

  SECTION("resources_nodes") {
    using namespace PE;
    std::string path =
        test::get_sample("PE", "PE64_x86-64_binary_mfc-application.exe");
    std::unique_ptr<PE::Binary> bin = PE::Parser::parse(path);
    ResourceNode* node = bin->resources();
    REQUIRE(ResourceDirectory::classof(node));
    auto clone = std::unique_ptr<ResourceNode>(node->clone());
    CHECK(*clone == *node);

    ResourceNode* current = node;
    while (!ResourceData::classof(current)) {
      if (current->childs().empty()) {
        break;
      }
      for (ResourceNode& child : current->childs()) {
        current = &child;
        break;
      }
    }
    REQUIRE(current != node);
    REQUIRE(current->is_data());
    {
      auto& data_node = static_cast<ResourceData&>(*current);
      auto clone = std::unique_ptr<ResourceNode>(data_node.clone());
      CHECK(*clone == data_node);
    }
  }

  SECTION("debug") {
    CHECK_THAT(to_string(static_cast<PE::Debug::TYPES>(-1)), Equals("UNKNOWN"));

    PE::Debug Generic;
    CHECK(Generic.type() == PE::Debug::TYPES::UNKNOWN);
    CHECK_FALSE(PE::CodeView::classof(&Generic));
    CHECK_FALSE(PE::Pogo::classof(&Generic));

    PE::CodeView CV(PE::CodeView::SIGNATURES::CV_50);
    CHECK(PE::CodeView::classof(&CV));
    CHECK_FALSE(PE::CodeViewPDB::classof(&CV));

    PE::CodeViewPDB PDB("test.pdb");
    CHECK(PE::CodeViewPDB::classof(PDB.clone().get()));
    CHECK_FALSE(PE::CodeViewPDB::classof(PDB.CodeView::clone().get()));
    {
      PE::Pogo Default;
      CHECK(PE::Pogo::classof(&Default));

      PE::Pogo PG(PE::Pogo::SIGNATURES::UNKNOWN);
      CHECK_FALSE(PE::CodeViewPDB::classof(&PG));
      CHECK(PE::Pogo::classof(&PG));
    }

    PE::Repro repro;
    CHECK(PE::Repro::classof(&repro));
  }

  SECTION("chpe-metadata") {
    PE::CHPEMetadata Generic;
    CHECK(Generic.kind() == PE::CHPEMetadata::KIND::UNKNOWN);
    CHECK(Generic.as<PE::CHPEMetadataARM64>() == nullptr);
    CHECK(Generic.as<PE::CHPEMetadataX86>() == nullptr);

    PE::CHPEMetadataARM64 ARM64(1);
    CHECK(PE::CHPEMetadataARM64::classof(ARM64.clone().get()));
    CHECK_FALSE(PE::CHPEMetadataARM64::classof(ARM64.CHPEMetadata::clone().get()));

    PE::CHPEMetadataX86 X86(1);
    CHECK(PE::CHPEMetadataX86::classof(X86.clone().get()));
    CHECK_FALSE(PE::CHPEMetadataX86::classof(X86.CHPEMetadata::clone().get()));
  }

  SECTION("classof") {
    std::string path =
        test::get_sample("PE", "PE64_x86-64_binary_mfc-application.exe");
    std::unique_ptr<LIEF::Binary> pe = LIEF::Parser::parse(path);
    CHECK(LIEF::PE::Binary::classof(pe.get()));
  }

  SECTION("to_string-coverage") {
    // FPO::FRAME_TYPE to_string
    CHECK_THAT(PE::to_string(PE::FPO::FRAME_TYPE::FPO), Equals("FPO"));
    CHECK_THAT(PE::to_string(PE::FPO::FRAME_TYPE::TRAP), Equals("TRAP"));
    CHECK_THAT(PE::to_string(PE::FPO::FRAME_TYPE::TSS), Equals("TSS"));
    CHECK_THAT(PE::to_string(PE::FPO::FRAME_TYPE::NON_FPO), Equals("NON_FPO"));
    CHECK_THAT(PE::to_string(static_cast<PE::FPO::FRAME_TYPE>(0xFF)),
               Equals("UNKNOWN"));

    // PDBChecksum::HASH_ALGO to_string
    CHECK_THAT(PE::to_string(PE::PDBChecksum::HASH_ALGO::SHA256),
               Equals("SHA256"));
    CHECK_THAT(PE::to_string(static_cast<PE::PDBChecksum::HASH_ALGO>(0xFF)),
               Equals("UNKNOWN"));

    // ExDllCharacteristics::CHARACTERISTICS to_string
    CHECK_THAT(
        PE::to_string(PE::ExDllCharacteristics::CHARACTERISTICS::CET_COMPAT),
        Equals("CET_COMPAT")
    );
    CHECK_THAT(PE::to_string(
                   static_cast<PE::ExDllCharacteristics::CHARACTERISTICS>(0xDEAD)
               ),
               Equals("UNKNOWN"));

    // ParserConfig to_string
    PE::ParserConfig cfg;
    std::ostringstream oss;
    oss << cfg;
    CHECK_FALSE(oss.str().empty());
  }

  SECTION("RsaInfo") {
    auto bin = PE::Parser::parse(test::get_sample("PE", "AppVClient.exe"));
    REQUIRE(bin != nullptr);
    REQUIRE_FALSE(bin->signatures().empty());

    const PE::Signature& signature = bin->signatures()[0];
    REQUIRE_FALSE(signature.certificates().empty());

    std::unique_ptr<PE::RsaInfo> info = signature.certificates()[0].rsa_info();
    REQUIRE(info != nullptr);
    const std::vector<uint8_t> modulus = info->N();
    REQUIRE_FALSE(modulus.empty());

    // The key must be owned by one object at a time
    PE::RsaInfo moved = std::move(*info);
    CHECK_FALSE(bool(*info));
    CHECK(moved.N() == modulus);

    PE::RsaInfo assigned = moved;
    assigned = std::move(moved);
    CHECK_FALSE(bool(moved));
    CHECK(assigned.N() == modulus);
  }

  SECTION("str-coverage") {
    std::string path =
        test::get_sample("PE", "PE64_x86-64_binary_mfc-application.exe");
    auto bin = PE::Parser::parse(path);
    REQUIRE(bin != nullptr);

    SECTION("Export") {
      auto dll = PE::Parser::parse(
          test::get_pe_sample("PE64_x86-64_library_libLIEF.dll")
      );
      REQUIRE(dll != nullptr);
      const PE::Export* exp = dll->get_export();
      REQUIRE(exp != nullptr);
      REQUIRE_FALSE(exp->entries().empty());

      std::ostringstream oss;
      oss << *exp;
      CHECK_FALSE(oss.str().empty());

      std::ostringstream oss2;
      oss2 << exp->entries()[0];
      CHECK_FALSE(oss2.str().empty());
    }

    SECTION("Import") {
      REQUIRE_FALSE(bin->imports().empty());
      const PE::Import& imp = bin->imports()[0];
      REQUIRE_FALSE(imp.entries().empty());

      std::ostringstream oss;
      oss << imp;
      CHECK_FALSE(oss.str().empty());

      std::ostringstream oss2;
      oss2 << imp.entries()[0];
      CHECK_FALSE(oss2.str().empty());
    }

    SECTION("Section") {
      REQUIRE_FALSE(bin->sections().empty());
      std::ostringstream oss;
      oss << bin->sections()[0];
      CHECK_FALSE(oss.str().empty());
    }

    SECTION("Relocation") {
      REQUIRE_FALSE(bin->relocations().empty());
      const PE::Relocation& reloc = bin->relocations()[0];
      REQUIRE_FALSE(reloc.entries().empty());

      std::ostringstream oss;
      oss << reloc;
      CHECK_FALSE(oss.str().empty());

      std::ostringstream oss2;
      oss2 << reloc.entries()[0];
      CHECK_FALSE(oss2.str().empty());
    }

    SECTION("DataDirectory") {
      REQUIRE_FALSE(bin->data_directories().empty());
      std::ostringstream oss;
      oss << bin->data_directories()[0];
      CHECK_FALSE(oss.str().empty());
    }

    SECTION("Debug") {
      REQUIRE_FALSE(bin->debug().empty());
      std::ostringstream oss;
      oss << bin->debug()[0];
      CHECK_FALSE(oss.str().empty());
    }

    SECTION("CodeIntegrity") {
      PE::CodeIntegrity ci;
      std::ostringstream oss;
      oss << ci;
      CHECK_FALSE(oss.str().empty());
    }
  }
}
