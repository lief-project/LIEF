/* Copyright 2024 - 2026 R. Thomas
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
#include "LIEF/DebugDeclOpt.hpp"
#include "LIEF/PDB/Function.hpp"
#include "PDB/pyPDB.hpp"

#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>

namespace LIEF::pdb::py {
template<>
void create<pdb::Function>(nb::module_& m) {
  nb::class_<pdb::Function> clazz(m, "Function",
                                  R"doc(
                                  )doc"_doc);
  clazz.def_prop_ro("name", &pdb::Function::name, "Name of the function"_doc)

      .def_prop_ro("RVA", &pdb::Function::RVA,
                   "The **Relative** Virtual Address of the function"_doc)

      .def_prop_ro("code_size", &pdb::Function::code_size,
                   "The size of the function"_doc)

      .def_prop_ro("section_name", &pdb::Function::section_name,
                   "The name of the section in which this function is defined"_doc)

      .def_prop_ro("debug_location", &pdb::Function::debug_location,
                   "Original source code location."_doc)

      .def(
          "to_decl",
          [](const pdb::Function& self, const DeclOpt* opt) {
            return opt ? self.to_decl(*opt) : self.to_decl();
          },
          "Generates a C/C++ definition for this function"_doc,
          "opt"_a.none() = nb::none()
      )

      .LIEF_DEFAULT_STR(Function);
}

}
