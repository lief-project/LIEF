/* Copyright 2025 - 2026 R. Thomas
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
#include "LIEF/Abstract/Binary.hpp" // IWYU pragma: keep
#include "LIEF/DWARF/Editor.hpp"
#include "LIEF/DWARF/editor/CompilationUnit.hpp"

#include "DWARF/pyDwarf.hpp"

#include "typing/StrOrPath.hpp"
#include <nanobind/stl/string.h>
#include <nanobind/stl/unique_ptr.h>

namespace LIEF::dwarf::py {
template<>
void create<dw::Editor>(nb::module_& m) {
  nb::module_ m_editor = m.def_submodule("editor");

  create<LIEF::dwarf::editor::Type>(m_editor);
  create<LIEF::dwarf::editor::Function>(m_editor);
  create<LIEF::dwarf::editor::Variable>(m_editor);
  create<LIEF::dwarf::editor::CompilationUnit>(m_editor);

  nb::class_<dw::Editor> editor(
      m, "Editor",
      "This class exposes the main API to create DWARF information"_doc
  );

  nb::enum_<dw::Editor::ARCH>(editor, "ARCH")
      .value("UNKNOWN", dw::Editor::ARCH::UNKNOWN)
      .value("X64", dw::Editor::ARCH::X64)
      .value("X86", dw::Editor::ARCH::X86)
      .value("AARCH64", dw::Editor::ARCH::AARCH64)
      .value("ARM", dw::Editor::ARCH::ARM);

  nb::enum_<dw::Editor::FORMAT>(editor, "FORMAT")
      .value("ELF", dw::Editor::FORMAT::ELF)
      .value("PE", dw::Editor::FORMAT::PE)
      .value("MACHO", dw::Editor::FORMAT::MACHO);

  editor
      .def_static("from_binary", &dw::Editor::from_binary,
                  "Instantiate an editor for the given binary object"_doc, "bin"_a)
      .def_static("create", &dw::Editor::create,
                  "Instantiate an editor for the given format and arch"_doc,
                  "fmt"_a, "arch"_a)
      .def("create_compilation_unit", &dw::Editor::create_compilation_unit,
           "Create a new compilation unit"_doc, nb::lock_self(),
           nb::keep_alive<0, 1>())
      .def(
          "write",
          [](dw::Editor& self, LIEF::py::typing::StrOrPath path) {
            self.write(path.to_string());
          },
          "Write the DWARF file to the specified output"_doc, "output"_a,
          nb::lock_self()
      );
}

}
