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
#include "LIEF/DWARF/Parameter.hpp"
#include "LIEF/DWARF/Type.hpp"
#include "LIEF/DWARF/types/Subroutine.hpp"
#include "pyutils.hpp"

#include <nanobind/stl/unique_ptr.h>
#include <nanobind/stl/vector.h>

namespace LIEF::dwarf::py {
template<>
void create<dw::types::Subroutine>(nb::module_& m) {
  nb::class_<dw::types::Subroutine, dw::Type> type(
      m, "Subroutine",
      "This class represents the ``DW_TAG_subroutine_type`` type"_doc
  );

  type.def_prop_ro("return_type", &dw::types::Subroutine::return_type,
                   R"doc(
                   Return the :class:`~.dwarf.Type` associated with the **return type** of this
                   function
                   )doc"_doc,
                   nb::keep_alive<0, 1>())
      .def_prop_ro("parameters", &dw::types::Subroutine::parameters,
                   "Parameters of this subroutine"_doc,
                   nb::call_policy<LIEF::py::returns_references_to<1>>());
}

}
