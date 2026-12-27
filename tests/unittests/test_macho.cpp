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
#include <sstream> // IWYU pragma: keep
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_predicate.hpp>
#include <catch2/matchers/catch_matchers_quantifiers.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "LIEF/MachO/Binary.hpp"
#include "LIEF/MachO/BuildToolVersion.hpp"
#include "LIEF/MachO/BuildVersion.hpp"
#include "LIEF/MachO/ChainedBindingInfo.hpp"
#include "LIEF/MachO/DataCodeEntry.hpp"
#include "LIEF/MachO/DyldChainedFixups.hpp"
#include "LIEF/MachO/DyldChainedFixupsCreator.hpp"
#include "LIEF/MachO/DyldChainedFormat.hpp"
#include "LIEF/MachO/DyldExportsTrie.hpp"
#include "LIEF/MachO/DylibCommand.hpp"
#include "LIEF/MachO/DylinkerCommand.hpp"
#include "LIEF/MachO/DynamicSymbolCommand.hpp"
#include "LIEF/MachO/EnumToString.hpp"
#include "LIEF/MachO/FatBinary.hpp"
#include "LIEF/MachO/FilesetCommand.hpp"
#include "LIEF/MachO/Header.hpp"
#include "LIEF/MachO/LinkEdit.hpp"
#include "LIEF/MachO/LoadCommand.hpp"
#include "LIEF/MachO/MainCommand.hpp"
#include "LIEF/MachO/Parser.hpp"
#include "LIEF/MachO/RPathCommand.hpp"
#include "LIEF/MachO/Relocation.hpp"
#include "LIEF/MachO/RelocationFixup.hpp"
#include "LIEF/MachO/Section.hpp"
#include "LIEF/MachO/SegmentCommand.hpp"
#include "LIEF/MachO/Symbol.hpp"
#include "LIEF/MachO/SymbolCommand.hpp"
#include "LIEF/MachO/json.hpp"
#include "LIEF/MachO/utils.hpp"
#include "LIEF/config.h"
#include "LIEF/errors.hpp"
#include "LIEF/logging.hpp"

#include "LIEF/Abstract/Parser.hpp"
#include "LIEF/BinaryStream/FileStream.hpp"
#include "LIEF/BinaryStream/SpanStream.hpp"

#include "utils.hpp"

using namespace LIEF;
using namespace std::string_literals;
using Catch::Matchers::Equals;

std::unique_ptr<MachO::Binary> reload(MachO::Binary& bin) {
  std::ostringstream oss;
  bin.write(oss);
  std::string buffer = oss.str();

  auto stream =
      std::make_unique<SpanStream>((const uint8_t*)buffer.data(), buffer.size());
  return MachO::Parser::parse(std::move(stream))->take(0);
}

TEST_CASE("lief.test.macho", "[lief][test][macho]") {
  SECTION("ptr_size") {
    const std::string path =
        test::get_macho_sample("FAT_MachO_x86-x86-64-binary_fatall.bin");
    auto fat = MachO::Parser::parse(path);
    REQUIRE(fat != nullptr);

    const LIEF::MachO::Binary* x86 = fat->get(MachO::Header::CPU_TYPE::X86);
    REQUIRE(x86 != nullptr);

    CHECK(x86->ptr_size() == 4);

    const LIEF::MachO::Binary* x86_64 = fat->get(MachO::Header::CPU_TYPE::X86_64);
    REQUIRE(x86_64 != nullptr);

    CHECK(x86_64->ptr_size() == 8);
  }

  SECTION("raw segment iteration from file") {
    const std::string path =
        test::get_macho_sample("FAT_MachO_x86-x86-64-binary_fatall.bin");

    const std::unique_ptr<LIEF::MachO::FatBinary> fat = MachO::Parser::parse(path);
    REQUIRE(fat != nullptr);
    REQUIRE(fat->size() == 2);

    auto stream = FileStream::from_file(path);
    REQUIRE(stream);

    for (const MachO::Binary& slice : *fat) {
      CAPTURE(slice.fat_offset());
      stream->setpos(slice.fat_offset());

      const auto segments = slice.segments();
      REQUIRE(!segments.empty());

      size_t index = 0;
      MachO::foreach_segment(*stream, [&](const std::string& name, uint64_t offset,
                                          uint64_t size, uint64_t addr,
                                          uint64_t vsize) {
        REQUIRE(index < segments.size());
        const MachO::SegmentCommand& segment = segments[index++];
        CHECK(segment.name() == name.c_str());
        CHECK(segment.file_offset() == offset);
        CHECK(segment.file_size() == size);
        CHECK(segment.virtual_address() == addr);
        CHECK(segment.virtual_size() == vsize);
      });
      CHECK(index == segments.size());
      CHECK(stream->pos() == slice.fat_offset());
    }
  }

  SECTION("LinkEdit-copy") {
    std::unique_ptr<MachO::FatBinary> fat = MachO::Parser::parse(
        test::get_macho_sample("MachO64_x86-64_binary_id.bin")
    );
    REQUIRE(fat != nullptr);

    const MachO::SegmentCommand* linkedit = fat->at(0)->get_segment("__LINKEDIT");
    REQUIRE(linkedit != nullptr);

    REQUIRE(MachO::LinkEdit::segmentof(*linkedit));

    MachO::LinkEdit copy(*static_cast<const MachO::LinkEdit*>(linkedit));
    fat.reset();

    copy.content(std::vector<uint8_t>(copy.content().size() + 0x100, 0xCC));
    CHECK(copy.content().size() == 11104);
  }

  SECTION("classof") {
    std::string path = test::get_macho_sample("alivcffmpeg_armv7.dylib");
    std::unique_ptr<LIEF::Binary> bin = LIEF::Parser::parse(path);
    CHECK(LIEF::MachO::Binary::classof(bin.get()));
  }

  SECTION("BuildVersion") {
    // Test the explicit constructor (platform, minos, sdk, tools)
    MachO::BuildVersion::version_t minos = {14, 0, 0};
    MachO::BuildVersion::version_t sdk = {14, 2, 0};
    MachO::BuildVersion::tools_list_t tools;
    MachO::BuildVersion bv(MachO::BuildVersion::PLATFORMS::MACOS, minos, sdk,
                           tools);

    CHECK(bv.platform() == MachO::BuildVersion::PLATFORMS::MACOS);
    CHECK(bv.minos() == minos);
    CHECK(bv.sdk() == sdk);
    CHECK(bv.tools().empty());

    // Test the print() method
    {
      std::ostringstream oss;
      bv.print(oss);
      std::string output = oss.str();
      CHECK_THAT(output, Catch::Matchers::ContainsSubstring("MACOS"));
      CHECK_THAT(output, Catch::Matchers::ContainsSubstring("14.0.0"));
      CHECK_THAT(output, Catch::Matchers::ContainsSubstring("14.2.0"));
    }

    // Test to_string with invalid enum value (covers fallback "UNKNOWN")
    CHECK_THAT(MachO::to_string(static_cast<MachO::BuildVersion::PLATFORMS>(9999)),
               Equals("UNKNOWN"));
  }

  SECTION("MainCommand") {
    MachO::MainCommand main_cmd(0x1234, 0x8000);
    CHECK(main_cmd.entrypoint() == 0x1234);
    CHECK(main_cmd.stack_size() == 0x8000);

    std::ostringstream oss;
    main_cmd.print(oss);
    CHECK_THAT(oss.str(), Catch::Matchers::ContainsSubstring("0x1234"));
  }

  SECTION("DylinkerCommand") {
    MachO::DylinkerCommand dylinker("/usr/lib/dyld");
    CHECK(dylinker.name() == "/usr/lib/dyld");

    std::ostringstream oss;
    dylinker.print(oss);
    CHECK_THAT(oss.str(), Catch::Matchers::ContainsSubstring("/usr/lib/dyld"));
  }

  SECTION("DynamicSymbolCommand") {
    MachO::DynamicSymbolCommand dyscmd;
    CHECK(dyscmd.command() == MachO::LoadCommand::TYPE::DYSYMTAB);

    std::ostringstream oss;
    dyscmd.print(oss);
    CHECK_THAT(oss.str(), Catch::Matchers::ContainsSubstring("local symbol"));
  }

  SECTION("DylibCommand-factories") {
    auto reexport = MachO::DylibCommand::reexport_dylib("/usr/lib/libfoo.dylib");
    CHECK(reexport.command() == MachO::LoadCommand::TYPE::REEXPORT_DYLIB);
    CHECK(reexport.name() == "/usr/lib/libfoo.dylib");

    auto upward = MachO::DylibCommand::load_upward_dylib("/usr/lib/libbar.dylib");
    CHECK(upward.command() == MachO::LoadCommand::TYPE::LOAD_UPWARD_DYLIB);

    auto lazy = MachO::DylibCommand::lazy_load_dylib("/usr/lib/libbaz.dylib");
    CHECK(lazy.command() == MachO::LoadCommand::TYPE::LAZY_LOAD_DYLIB);
  }

  SECTION("RPathCommand") {
    MachO::RPathCommand rpath("@executable_path/../Frameworks");
    CHECK(rpath.path() == "@executable_path/../Frameworks");
    CHECK(rpath.command() == MachO::LoadCommand::TYPE::RPATH);
    CHECK(rpath.size() > 0);
  }

  SECTION("copy") {
    const MachO::RPathCommand rpath("@executable_path/../Frameworks");
    const std::unique_ptr<MachO::LoadCommand> clone =
        static_cast<const MachO::LoadCommand&>(rpath).clone();
    REQUIRE(MachO::RPathCommand::classof(clone.get()));
    CHECK(static_cast<const MachO::RPathCommand&>(*clone).path() == rpath.path());

    const MachO::SegmentCommand segment("__TEST", {1, 2, 3});
    const std::unique_ptr<MachO::LoadCommand> segment_clone = segment.clone();
    CHECK(static_cast<const MachO::SegmentCommand&>(*segment_clone).name() ==
          "__TEST");
  }

  SECTION("copy-chained-pointers") {
    const std::string path =
        test::get_macho_sample("macho-arm64-osx-vtable-chained-fixups.bin");

    std::unique_ptr<MachO::FatBinary> fat = MachO::Parser::parse(path);
    REQUIRE(fat != nullptr);

    const MachO::DyldChainedFixups* fixups = fat->at(0)->dyld_chained_fixups();
    REQUIRE(fixups != nullptr);
    REQUIRE_FALSE(fixups->bindings().empty());

    const MachO::ChainedBindingInfo& info = fixups->bindings()[0];
    MachO::ChainedBindingInfo binding = info;
    CHECK(binding.address() == info.address());
    CHECK(binding.offset() == info.offset());

    const MachO::ChainedBindingInfo moved_binding = std::move(binding);
    CHECK(moved_binding.address() == info.address());
    CHECK(moved_binding.sign_extended_addend() == info.sign_extended_addend());

    MachO::ChainedBindingInfo assigned_binding(info.format(), /*is_weak=*/false);
    assigned_binding = info;
    assigned_binding = moved_binding;
    CHECK(assigned_binding.sign_extended_addend() == info.sign_extended_addend());
    assigned_binding = MachO::ChainedBindingInfo(info);
    CHECK(assigned_binding.sign_extended_addend() == info.sign_extended_addend());

    size_t nb_fixups = 0;
    for (const MachO::Relocation& relocation : fat->at(0)->relocations()) {
      if (!MachO::RelocationFixup::classof(relocation)) {
        continue;
      }
      const auto& fixup = static_cast<const MachO::RelocationFixup&>(relocation);
      ++nb_fixups;

      MachO::RelocationFixup copy = fixup;
      const MachO::RelocationFixup moved = std::move(copy);
      CHECK(moved.address() == fixup.address());
      CHECK(moved.target() == fixup.target());

      MachO::RelocationFixup assigned(fixup.ptr_format(), /*imagebase=*/0);
      assigned = moved;
      CHECK(assigned.address() == fixup.address());
      CHECK(assigned.size() == fixup.size());
      CHECK(assigned.target() == fixup.target());
      assigned = MachO::RelocationFixup(fixup);
      CHECK(assigned.target() == fixup.target());

      // Reallocations of the vector
      std::vector<MachO::RelocationFixup> values;
      values.reserve(4);

      for (size_t i = 0; i < 4; ++i) {
        values.push_back(fixup);
      }
      CHECK(values.front().target() == fixup.target());
    }
    CHECK(nb_fixups > 0);
  }

  SECTION("copy-values") {
    MachO::FilesetCommand fileset("com.apple.kernel");
    MachO::FilesetCommand other_fileset("com.apple.driver");
    fileset = other_fileset;
    CHECK(fileset.name() == "com.apple.driver");
    fileset.swap(other_fileset);
    CHECK(other_fileset.name() == "com.apple.driver");

    // Fileset whose entry is the binary itself
    std::vector<uint8_t> raw(40);
    raw[0] = 0x35; // LC_FILESET_ENTRY
    raw[3] = 0x80;
    raw[4] = 40;  // `cmdsize`
    raw[24] = 32; // Offset of the name
    raw[32] = 'a';
    MachO::LoadCommand command(MachO::LoadCommand::TYPE::FILESET_ENTRY, 40);
    command.data(raw);
    std::unique_ptr<MachO::FatBinary> kernel = MachO::Parser::parse(
        test::get_macho_sample("MachO64_x86-64_binary_id.bin")
    );
    REQUIRE(kernel != nullptr);
    REQUIRE(kernel->at(0)->add(command) != nullptr);
    kernel = MachO::Parser::parse(kernel->at(0)->raw());
    REQUIRE(kernel != nullptr);
    MachO::LoadCommand* entry = kernel->at(0)->get(command.command());
    REQUIRE(entry != nullptr);
    REQUIRE(MachO::FilesetCommand::classof(entry));
    auto& kernel_entry = static_cast<MachO::FilesetCommand&>(*entry);
    REQUIRE(kernel_entry.binary() != nullptr);
    kernel_entry = fileset;
    CHECK(kernel_entry.binary() == nullptr);

    const std::string path =
        test::get_macho_sample("macho-arm64-osx-chained-fixups.bin");
    std::unique_ptr<MachO::FatBinary> fat = MachO::Parser::parse(path);
    REQUIRE(fat != nullptr);
    const MachO::Binary& bin = *fat->at(0);

    MachO::Symbol* imported = fat->at(0)->get_symbol("_printf");
    REQUIRE(imported != nullptr);
    REQUIRE(imported->library() != nullptr);
    *imported = MachO::Symbol();
    CHECK(imported->library() == nullptr);

    const MachO::DyldChainedFixups* fixups = bin.dyld_chained_fixups();
    REQUIRE(fixups != nullptr);
    REQUIRE(fixups->imports_count() > 0);
    const std::unique_ptr<MachO::LoadCommand> clone = fixups->clone();
    REQUIRE(MachO::DyldChainedFixups::classof(clone.get()));
    const auto& new_fixups = static_cast<const MachO::DyldChainedFixups&>(*clone);
    CHECK(new_fixups.fixups_version() == fixups->fixups_version());
    CHECK(new_fixups.starts_offset() == fixups->starts_offset());
    CHECK(new_fixups.imports_offset() == fixups->imports_offset());
    CHECK(new_fixups.symbols_offset() == fixups->symbols_offset());
    CHECK(new_fixups.imports_count() == fixups->imports_count());
    CHECK(new_fixups.symbols_format() == fixups->symbols_format());
    CHECK(new_fixups.imports_format() == fixups->imports_format());

    size_t nb_categories = 0;
    for (const MachO::Symbol& symbol : bin.symbols()) {
      if (symbol.category() == MachO::Symbol::CATEGORY::NONE) {
        continue;
      }
      ++nb_categories;
      const MachO::Symbol copy = symbol;
      CHECK(copy.category() == symbol.category());
      MachO::Symbol assigned;
      assigned = symbol;
      CHECK(assigned.category() == symbol.category());
    }
    CHECK(nb_categories > 0);

    struct TestSegment : public MachO::SegmentCommand {
      TestSegment(const MachO::SegmentCommand& segment) :
        MachO::SegmentCommand(segment) {}

      void exchange(TestSegment& other) {
        swap(other);
      }
    };
    const MachO::SegmentCommand* text = bin.get_segment("__TEXT");
    const MachO::SegmentCommand* data = bin.get_segment("__DATA_CONST");
    REQUIRE(text != nullptr);
    REQUIRE(data != nullptr);
    REQUIRE_FALSE(text->sections().empty());
    REQUIRE_FALSE(data->sections().empty());

    TestSegment lhs(*text);
    {
      TestSegment rhs(*data);
      lhs.exchange(rhs);
      CHECK(rhs.name() == "__TEXT");
      for (const MachO::Section& section : rhs.sections()) {
        CHECK(section.segment() == &rhs);
      }
    }
    CHECK(lhs.name() == "__DATA_CONST");
    REQUIRE(lhs.sections().size() == data->sections().size());
    for (const MachO::Section& section : lhs.sections()) {
      CHECK(section.segment() == &lhs);
    }
  }

  SECTION("LoadCommand-is_linkedit_data") {
    SECTION("DyldInfo, DynamicSymbolCommand, FunctionStarts, DataInCode, "
            "CodeSignature, SymbolCommand") {
      std::string path = test::get_macho_sample("MachO64_x86-64_binary_sshd.bin");
      auto bin = MachO::Parser::parse(path)->take(0);
      REQUIRE(bin != nullptr);
      size_t linkedit_count = 0;
      for (const auto& cmd : bin->commands()) {
        if (MachO::LoadCommand::is_linkedit_data(cmd)) {
          linkedit_count++;
        }
      }
      CHECK(linkedit_count >= 5);
    }
    SECTION("DyldExportsTrie, DyldChainedFixups") {
      std::string path = test::get_macho_sample(
          "9edfb04c55289c6c682a25211a4b30b927a86fe50b014610d04d6055bd4ac23d_"
          "crypt_and_hash.macho"
      );
      auto fat = MachO::Parser::parse(path);
      REQUIRE(fat != nullptr);
      auto bin = fat->take(MachO::Header::CPU_TYPE::ARM64);
      REQUIRE(bin != nullptr);
      size_t linkedit_count = 0;
      for (const auto& cmd : bin->commands()) {
        if (MachO::LoadCommand::is_linkedit_data(cmd)) {
          linkedit_count++;
        }
      }
      CHECK(linkedit_count >= 6);
    }
    SECTION("SegmentSplitInfo") {
      std::string path =
          test::get_macho_sample("FAT_MachO_x86_x86-64_library_libdyld.dylib");
      auto fat = MachO::Parser::parse(path);
      REQUIRE(fat != nullptr);
      auto bin = fat->take(1);
      REQUIRE(bin != nullptr);
      const auto is_ssi = [](const MachO::LoadCommand& cmd) {
        return MachO::LoadCommand::is_linkedit_data(cmd) &&
               cmd.command() == MachO::LoadCommand::TYPE::SEGMENT_SPLIT_INFO;
      };
      CHECK_THAT(bin->commands(),
                 Catch::Matchers::AnyMatch(
                     Catch::Matchers::Predicate<const MachO::LoadCommand&>(
                         is_ssi, "is a SEGMENT_SPLIT_INFO linkedit command"
                     )
                 ));
    }
  }

  SECTION("sort_segments-no-segment") {
    std::string path = test::get_macho_sample("MachO64_x86-64_binary_sshd.bin");
    std::unique_ptr<MachO::Binary> bin = MachO::Parser::parse(path)->take(0);
    REQUIRE(bin != nullptr);
    REQUIRE(bin->remove(MachO::LoadCommand::TYPE::SEGMENT_64));
    REQUIRE(bin->segments().empty());

    const size_t nb_commands = bin->commands().size();
    bin->sort_segments();
    CHECK(bin->segments().empty());
    CHECK(bin->commands().size() == nb_commands);
  }

  SECTION("to_string-fallbacks") {
    // BuildToolVersion: invalid TOOLS enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::BuildToolVersion::TOOLS>(9999)),
               Equals("UNKNOWN"));

    // DataCodeEntry: invalid TYPES enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::DataCodeEntry::TYPES>(9999)),
               Equals("UNKNOWN"));

    // DYLD_CHAINED_FORMAT: invalid enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::DYLD_CHAINED_FORMAT>(9999)),
               Equals("UNKNOWN"));

    // DYLD_CHAINED_PTR_FORMAT: invalid enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::DYLD_CHAINED_PTR_FORMAT>(9999)),
               Equals("UNKNOWN"));

    // Header::FLAGS: invalid enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::Header::FLAGS>(0x40000000)),
               Equals("UNKNOWN"));

    // Header::FILE_TYPE: invalid enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::Header::FILE_TYPE>(9999)),
               Equals("UNKNOWN"));

    // Header::CPU_TYPE: invalid enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::Header::CPU_TYPE>(9999)),
               Equals("UNKNOWN"));

    // LoadCommand::TYPE: invalid enum
    CHECK_THAT(MachO::to_string(static_cast<MachO::LoadCommand::TYPE>(0xFFFFFFFF)),
               Equals("UNKNOWN"));
  }

  SECTION("DyldChainedFixupsCreator") {
    SECTION("x86-64 relative targets and segment ownership") {
      std::unique_ptr<LIEF::MachO::Binary> bin =
          MachO::Parser::parse(
              test::get_macho_sample("libsystem_blocks_x86_64.dylib")
          )
              ->take(0);

      REQUIRE(bin != nullptr);
      REQUIRE(bin->header().cpu_type() == MachO::Header::CPU_TYPE::X86_64);

      // clang-format off
      const std::pair<std::string, std::string> hooks[] = {
        {"__ZL20_Block_retain_object",    "__ZL28_Block_retain_object_defaultPKv"},
        {"__ZL21_Block_release_object",   "__ZL29_Block_release_object_defaultPKv"},
        {"__ZL23_Block_destructInstance", "__ZL31_Block_destructInstance_defaultPKv"},
      };
      // clang-format on

      MachO::DyldChainedFixupsCreator creator;
      for (const auto& [ptr, impl] : hooks) {
        creator.add_relocation(bin->get_symbol(ptr)->value(),
                               bin->get_symbol(impl)->value());
      }
      REQUIRE(creator.create(*bin) != nullptr);

      const auto check = [&](const MachO::Binary& image) {
        auto relocations = image.relocations();
        REQUIRE(relocations.size() == std::size(hooks));

        for (size_t i = 0; i < std::size(hooks); ++i) {
          const auto& fixup =
              static_cast<const MachO::RelocationFixup&>(relocations[i]);
          CHECK(fixup.ptr_format() ==
                MachO::DYLD_CHAINED_PTR_FORMAT::PTR_64_OFFSET);
          CHECK(fixup.address() == image.get_symbol(hooks[i].first)->value());
          CHECK(fixup.target() == image.get_symbol(hooks[i].second)->value());
          CHECK(fixup.segment() == image.get_segment("__DATA_DIRTY"));
        }
      };

      check(*bin);

      std::unique_ptr<MachO::Binary> rebuilt = reload(*bin);
      REQUIRE(rebuilt != nullptr);

      check(*rebuilt);
    }

    SECTION("Simple Imports") {
      std::string path = test::get_macho_sample("liblog_srp.dylib");
      std::unique_ptr<MachO::Binary> bin = MachO::Parser::parse(path)->take(0);
      REQUIRE(bin != nullptr);

      uint64_t __auth_got = bin->get_section("__auth_got")->virtual_address();
      MachO::DyldChainedFixupsCreator()
          .add_binding(__auth_got + 0 * sizeof(uint64_t), "_calloc")
          .add_binding(__auth_got + 4 * sizeof(uint64_t), "_dlopen")
          .create(*bin);
      std::unique_ptr<MachO::Binary> new_bin = reload(*bin);
      const MachO::DyldChainedFixups* fixups = new_bin->dyld_chained_fixups();
      REQUIRE(fixups != nullptr);
      auto bindings = fixups->bindings();
      REQUIRE(bindings.size() == 2);
      CHECK(bindings[0].address() == __auth_got);
      CHECK(bindings[0].symbol()->name() == "_calloc");
      CHECK(bindings[0].library()->name() == "/usr/lib/libSystem.B.dylib");

      CHECK(bindings[1].address() == __auth_got + 4 * sizeof(uint64_t));
      CHECK(bindings[1].symbol()->name() == "_dlopen");
      CHECK(bindings[1].library()->name() == "/usr/lib/libSystem.B.dylib");
    }

    SECTION("Imports with relocations") {
      std::string path = test::get_macho_sample("liblog_srp.dylib");
      std::unique_ptr<MachO::Binary> bin = MachO::Parser::parse(path)->take(0);
      REQUIRE(bin != nullptr);

      uint64_t __auth_got = bin->get_section("__auth_got")->virtual_address();
      {
        logging::Scoped Scope(logging::Level::Warn);
        MachO::DyldChainedFixupsCreator()
            .add_binding(__auth_got + 0 * sizeof(uint64_t), "_calloc")
            .add_relocation(__auth_got + 2 * sizeof(uint64_t),
                            bin->imagebase() + 0xdeadc0de)
            .add_binding(__auth_got + 4 * sizeof(uint64_t), "_dlopen")
            .create(*bin);
      }
      std::unique_ptr<MachO::Binary> new_bin = reload(*bin);
      const MachO::DyldChainedFixups* fixups = new_bin->dyld_chained_fixups();
      REQUIRE(fixups != nullptr);
      auto bindings = fixups->bindings();
      REQUIRE(bindings.size() == 2);
      CHECK(bindings[0].address() == __auth_got);
      CHECK(bindings[0].symbol()->name() == "_calloc");
      CHECK(bindings[0].library()->name() == "/usr/lib/libSystem.B.dylib");

      CHECK(bindings[1].address() == __auth_got + 4 * sizeof(uint64_t));
      CHECK(bindings[1].symbol()->name() == "_dlopen");
      CHECK(bindings[1].library()->name() == "/usr/lib/libSystem.B.dylib");
      auto relocations = new_bin->relocations();
      REQUIRE(relocations.size() == 1);
      auto& fixup = static_cast<const MachO::RelocationFixup&>(relocations[0]);

      CHECK(fixup.address() == __auth_got + 2 * sizeof(uint64_t));
      CHECK(fixup.target() - new_bin->imagebase() == 0xdeadc0de);
    }
  }

  SECTION("layout-without-symtab") {
    std::unique_ptr<MachO::FatBinary> fat = MachO::Parser::parse(
        test::get_macho_sample("MachO64_x86-64_object_HelloWorld64.o")
    );
    REQUIRE(fat != nullptr);

    MachO::Binary& bin = *fat->at(0);

    for (MachO::Section& section : bin.sections()) {
      section.offset(0);
      section.size(0);
    }
    REQUIRE(bin.symbol_command() != nullptr);
    bin.remove(*bin.symbol_command());

    REQUIRE(bin.dynamic_symbol_command() != nullptr);
    bin.remove(*bin.dynamic_symbol_command());

    std::string error;
    CHECK(MachO::check_layout(bin, &error));
    CHECK(error.empty());
  }

  if constexpr (lief_json_support) {
    SECTION("to_json") {
      const std::unique_ptr<MachO::FatBinary> fat = MachO::Parser::parse(
          test::get_macho_sample("MachO64_x86-64_binary_id.bin")
      );
      REQUIRE(fat != nullptr);
      CHECK(MachO::to_json(fat->at(0)->header()).find(R"("file_type":)") !=
            std::string::npos);
    }
  }
}
