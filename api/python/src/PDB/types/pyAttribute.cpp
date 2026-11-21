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
#include "LIEF/PDB/types/Attribute.hpp"
#include "PDB/pyPDB.hpp"
#include "PDB/pyType.hpp"

#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>

namespace LIEF::pdb::py {
template<>
void create<pdb::types::Attribute>(nb::module_& m) {
  nb::class_<pdb::types::Attribute> type(
      m, "Attribute",
      R"doc(
      This class represents an attribute (``LF_MEMBER``) in an aggregate (class,
      struct, union, ...)
      )doc"_doc
  );

  type.def_prop_ro("name", &pdb::types::Attribute::name,
                   "Name of this attribute."_doc)

      .def_prop_ro("type", &pdb::types::Attribute::type,
                   "Type of this attribute"_doc, nb::keep_alive<0, 1>())
      .def_prop_ro("field_offset", &pdb::types::Attribute::field_offset,
                   "Offset of this attribute in the aggregate"_doc);
}

}
