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
#include "DWARF/pyDwarf.hpp"
#include "LIEF/DWARF/Type.hpp"
#include "LIEF/DWARF/types/Enum.hpp"
#include "pyutils.hpp"

#include <nanobind/stl/optional.h>

#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/vector.h>

namespace LIEF::dwarf::py {
template<>
void create<dw::types::Enum>(nb::module_& m) {
  using Enum = dw::types::Enum;
  nb::class_<Enum, dw::Type> type(
      m, "Enum", "This class represents the ``DW_TAG_enumeration_type`` type"_doc
  );

  nb::class_<Enum::Entry>(
      type, "Entry",
      R"doc(
      This class represents an enum entry which is essentially composed of a
      name and its value (integer).
      )doc"_doc
  )
      .def_prop_ro("name", &Enum::Entry::name, "Enum entry's name"_doc)

      .def_prop_ro("value", &Enum::Entry::value, "Enum entry's value"_doc);

  type.def_prop_ro("entries", &Enum::entries,
                   "Entries associated with this enum"_doc,
                   nb::call_policy<LIEF::py::returns_references_to<1>>())

      .def_prop_ro("underlying_type", &Enum::underlying_type,
                   "The underlying type that is used to encode this enum"_doc,
                   nb::rv_policy::reference_internal, nb::keep_alive<0, 1>())

      .def("find_entry", &Enum::find_entry,
           "Try to find the entry matching the given value"_doc, "value"_a,
           nb::keep_alive<0, 1>());
}

}
