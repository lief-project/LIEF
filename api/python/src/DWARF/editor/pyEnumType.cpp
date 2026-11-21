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
#include "LIEF/DWARF/editor/EnumType.hpp"

#include "DWARF/pyDwarf.hpp"

#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>

namespace LIEF::dwarf::py {
template<>
void create<dw::editor::EnumType>(nb::module_& m) {
  nb::class_<dw::editor::EnumType, dw::editor::Type> E(
      m, "EnumType",
      R"doc(
      This class represents an editable enum type (``DW_TAG_enumeration_type``)
      )doc"_doc
  );

  nb::class_<dw::editor::EnumType::Value>(
      E, "Value", "This class represents an enum value"_doc
  );

  E.def("set_size", &dw::editor::EnumType::set_size,
        R"doc(
        Define the number of bytes required to hold an instance of the
        enumeration (``DW_AT_byte_size``).
        )doc"_doc,
        "size"_a, nb::rv_policy::reference_internal)

      .def("set_underlying_type", &dw::editor::EnumType::set_underlying_type,
           "Set the underlying type that is used to encode this enum"_doc,
           "type"_a, nb::rv_policy::reference_internal)

      .def("add_value", &dw::editor::EnumType::add_value,
           "Add an enum value by specifying its name and its integer value."_doc,
           "name"_a, "value"_a, nb::rv_policy::reference_internal,
           nb::keep_alive<0, 1>());
}

}
