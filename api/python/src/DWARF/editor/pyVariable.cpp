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
#include "LIEF/DWARF/Location.hpp"    // IWYU pragma: keep
#include "LIEF/DWARF/editor/Type.hpp" // IWYU pragma: keep
#include "LIEF/DWARF/editor/Variable.hpp"

#include "DWARF/pyDwarf.hpp"

#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>

namespace LIEF::dwarf::py {
template<>
void create<dw::editor::Variable>(nb::module_& m) {
  nb::class_<dw::editor::Variable> V(
      m, "Variable",
      R"doc(
      This class represents an **editable** DWARF variable which can be
      scoped by a function or a compilation unit (``DW_TAG_variable``)
      )doc"_doc
  );

  V.def("set_location", &dw::editor::Variable::set_location,
        "Set the ``DW_AT_location`` of this variable."_doc, "location"_a,
        nb::rv_policy::reference_internal)

      .def(
          "set_addr", &dw::editor::Variable::set_addr,
          R"doc(
          Set the global address of this variable. Setting this address is only
          relevant in the case of a static global variable. For stack variable, you
          should use :meth:`~.Variable.set_stack_offset`.

          This function sets the ``DW_AT_location`` attribute
          )doc"_doc,
          "addr"_a, nb::rv_policy::reference_internal
      )

      .def("set_stack_offset", &dw::editor::Variable::set_stack_offset,
           R"doc(
           Set the stack offset of this variable.

           This function sets the ``DW_AT_location`` attribute
           )doc"_doc,
           "offset"_a, nb::rv_policy::reference_internal)

      .def("set_external", &dw::editor::Variable::set_external,
           "Mark this variable as **imported**"_doc,
           nb::rv_policy::reference_internal)

      .def("set_type", &dw::editor::Variable::set_type,
           "Set the type of the current variable"_doc, "type"_a,
           nb::rv_policy::reference_internal)

      .def("add_description", &dw::editor::Variable::add_description,
           R"doc(
           Create a ``DW_AT_description`` entry with the description
           provided in parameter.
           )doc"_doc,
           "description"_a, nb::rv_policy::reference_internal);
}

}
