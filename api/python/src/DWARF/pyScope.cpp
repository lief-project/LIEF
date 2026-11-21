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
#include "LIEF/DWARF/Scope.hpp"

#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>

namespace LIEF::dwarf::py {
template<>
void create<dw::Scope>(nb::module_& m) {
  nb::class_<dw::Scope> scope(
      m, "Scope",
      R"doc(
      This class materializes a scope in which :class:`~.dwarf.Function`,
      :class:`~.dwarf.Variable`, :class:`~.dwarf.Type`, ... can be defined.
      )doc"_doc
  );

  nb::enum_<dw::Scope::TYPE>(scope, "TYPE")
      .value("UNKNOWN", dw::Scope::TYPE::UNKNOWN)
      .value("UNION", dw::Scope::TYPE::UNION)
      .value("CLASS", dw::Scope::TYPE::CLASS)
      .value("STRUCT", dw::Scope::TYPE::STRUCT)
      .value("NAMESPACE", dw::Scope::TYPE::NAMESPACE)
      .value("FUNCTION", dw::Scope::TYPE::FUNCTION)
      .value("COMPILATION_UNIT", dw::Scope::TYPE::COMPILATION_UNIT);

  scope
      .def_prop_ro(
          "name", &dw::Scope::name,
          R"doc(
          Name of the scope. For instance namespace's name or function's name.
          )doc"_doc
      )

      .def_prop_ro("parent", &dw::Scope::parent, "Parent scope (if any)."_doc,
                   nb::keep_alive<0, 1>())

      .def_prop_ro("type", &dw::Scope::type, "The current scope type."_doc)

      .def("chained", &dw::Scope::chained,
           R"doc(
           Represent the whole chain of all (parent) scopes using the provided
           separator. E.g. ``ns1::ns2::Class1::Struct2::Type``.
           )doc"_doc,
           "sep"_a = "::");
}
}
