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
#include "LIEF/PDB/types/Array.hpp"
#include "PDB/pyPDB.hpp"

#include <nanobind/stl/unique_ptr.h>

namespace LIEF::pdb::py {
template<>
void create<pdb::types::Array>(nb::module_& m) {
  using Array = pdb::types::Array;
  nb::class_<pdb::types::Array, pdb::Type> type(
      m, "Array", "This class represents a ``LF_ARRAY`` PDB type."_doc
  );

  type.def_prop_ro("numberof_elements", &Array::numberof_elements,
                   "Number of elements in this array"_doc)

      .def_prop_ro("element_type", &Array::element_type,
                   "Type of the elements"_doc, nb::keep_alive<0, 1>())

      .def_prop_ro("index_type", &Array::index_type, "Type of the index"_doc,
                   nb::keep_alive<0, 1>());
}

}
