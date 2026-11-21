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
#include "LIEF/PDB/PublicSymbol.hpp"
#include "PDB/pyPDB.hpp"

#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>

namespace LIEF::pdb::py {
template<>
void create<PublicSymbol>(nb::module_& m) {
  nb::class_<PublicSymbol> clazz(
      m, "PublicSymbol",
      R"doc(
      This class provides general information (RVA, name) about a symbol
      from the PDB's public symbol stream (or Public symbol hash stream)
      )doc"_doc
  );
  clazz.def_prop_ro("name", &PublicSymbol::name, "Name of the symbol"_doc)

      .def_prop_ro(
          "section_name", &PublicSymbol::section_name,
          R"doc(
          Name of the section in which this symbol is defined (e.g. ``.text``).
          This function returns an empty string if the section's name can't be found
          )doc"_doc
      )

      .def_prop_ro("RVA", &PublicSymbol::RVA,
                   R"doc(
                   **Relative** Virtual Address of this symbol.

                   This function returns 0 if the RVA can't be computed.
                   )doc"_doc)

      .def_prop_ro("demangled_name", &PublicSymbol::demangled_name,
                   "Demangled representation of the symbol"_doc)

      .LIEF_DEFAULT_STR(PublicSymbol);
}

}
