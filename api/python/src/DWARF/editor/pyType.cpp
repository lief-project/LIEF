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
#include "LIEF/DWARF/editor/ArrayType.hpp"
#include "LIEF/DWARF/editor/BaseType.hpp"
#include "LIEF/DWARF/editor/EnumType.hpp"
#include "LIEF/DWARF/editor/FunctionType.hpp"
#include "LIEF/DWARF/editor/PointerType.hpp"
#include "LIEF/DWARF/editor/StructType.hpp"
#include "LIEF/DWARF/editor/Type.hpp"
#include "LIEF/DWARF/editor/TypeDef.hpp"

#include "DWARF/pyDwarf.hpp"

#include <nanobind/stl/unique_ptr.h>

namespace LIEF::dwarf::py {
template<>
void create<dw::editor::Type>(nb::module_& m) {
  nb::class_<dw::editor::Type>(
      m, "Type",
      R"doc(
      This class is the base class for any types created when editing DWARF debug
      info.

      A type is owned by a :class:`lief.dwarf.editor.CompilationUnit` and should be
      created from this class.
      )doc"_doc
  )
      .def("pointer_to", &dw::editor::Type::pointer_to,
           "Create a pointer type pointing to this type"_doc,
           nb::keep_alive<0, 1>());

  create<LIEF::dwarf::editor::PointerType>(m);
  create<LIEF::dwarf::editor::EnumType>(m);
  create<LIEF::dwarf::editor::BaseType>(m);
  create<LIEF::dwarf::editor::ArrayType>(m);
  create<LIEF::dwarf::editor::FunctionType>(m);
  create<LIEF::dwarf::editor::TypeDef>(m);
  create<LIEF::dwarf::editor::StructType>(m);
}

}
