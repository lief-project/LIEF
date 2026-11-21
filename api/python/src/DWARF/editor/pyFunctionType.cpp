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
#include "LIEF/DWARF/editor/FunctionType.hpp"

#include "DWARF/pyDwarf.hpp"

#include <nanobind/stl/string.h>
#include <nanobind/stl/unique_ptr.h>

namespace LIEF::dwarf::py {
template<>
void create<dw::editor::FunctionType>(nb::module_& m) {
  nb::class_<dw::editor::FunctionType, dw::editor::Type> F(
      m, "FunctionType",
      "This class represents a function type (``DW_TAG_subroutine_type``)"_doc
  );

  nb::class_<dw::editor::FunctionType::Parameter> FP(
      F, "Parameter", "This class represents a function's parameter"_doc
  );
  F.def("set_return_type", &dw::editor::FunctionType::set_return_type,
        "Set the return type of this function"_doc, "type"_a,
        nb::rv_policy::reference_internal)

      .def("add_parameter", &dw::editor::FunctionType::add_parameter,
           "Add a parameter"_doc, "type"_a, nb::keep_alive<0, 1>());
}

}
