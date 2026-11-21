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
#include "LIEF/PDB/types/Enum.hpp"
#include "PDB/pyPDB.hpp"
#include "pyutils.hpp"

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>
#include <nanobind/stl/vector.h>

namespace LIEF::pdb::py {
template<>
void create<pdb::types::Enum>(nb::module_& m) {
  using Enum = pdb::types::Enum;
  nb::class_<Enum, pdb::Type> type(
      m, "Enum", "This class represents a ``LF_ENUM`` PDB type"_doc
  );

  nb::class_<Enum::Entry> entry(
      type, "Entry",
      R"doc(
      This class represents an enum entry which is essentially composed of a name
      and its value (integer).
      )doc"_doc
  );

  entry.def_prop_ro("name", &Enum::Entry::name, "Enum entry's name"_doc)

      .def_prop_ro("value", &Enum::Entry::value,
                   "Enum entry's value (if any)"_doc);

  type.def_prop_ro("unique_name", &Enum::unique_name, "Enum's mangled name"_doc)

      .def_prop_ro("entries", &Enum::entries,
                   "Return the different entries associated with this enum"_doc,
                   nb::call_policy<LIEF::py::returns_references_to<1>>())

      .def_prop_ro("underlying_type", &Enum::underlying_type,
                   "The underlying type that is used to encode this enum"_doc,
                   nb::keep_alive<0, 1>())

      .def("find_entry", &Enum::find_entry,
           "Try to find the enum matching the given value"_doc, "value"_a,
           nb::keep_alive<0, 1>());
}

}
