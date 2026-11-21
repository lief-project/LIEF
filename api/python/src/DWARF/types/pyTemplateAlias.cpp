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
#include "LIEF/DWARF/types/TemplateAlias.hpp"
#include "pyutils.hpp"

#include <nanobind/stl/unique_ptr.h>
#include <nanobind/stl/vector.h>

namespace LIEF::dwarf::py {
template<>
void create<dw::types::TemplateAlias>(nb::module_& m) {
  nb::class_<dw::types::TemplateAlias, dw::Type> type(
      m, "TemplateAlias",
      "This class represents the ``DW_TAG_template_alias`` type"_doc
  );

  type.def_prop_ro("parameters", &dw::types::TemplateAlias::parameters,
                   "Parameters associated with the underlying template"_doc,
                   nb::call_policy<LIEF::py::returns_references_to<1>>())

      .def_prop_ro("underlying_type", &dw::types::TemplateAlias::underlying_type,
                   "The underlying type aliased by this type."_doc,
                   nb::keep_alive<0, 1>());
}

}
