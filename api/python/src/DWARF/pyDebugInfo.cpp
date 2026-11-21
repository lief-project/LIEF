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
#include "LIEF/Abstract/DebugInfo.hpp"
#include "LIEF/DWARF/DebugInfo.hpp"

#include <nanobind/make_iterator.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>

#include "pyOwningIterator.hpp"

namespace LIEF::dwarf::py {
template<>
void create<dw::DebugInfo>(nb::module_& m) {
  nb::class_<dw::DebugInfo, LIEF::DebugInfo> dbg_info(
      m, "DebugInfo",
      R"doc(
      This class represents a DWARF debug information. It can embed different
      compilation units which can be accessed through :attr:`~.compilation_units`.

      This class can be instantiated from :attr:`lief.Binary.debug_info` or
      :func:`lief.dwarf.load`
      )doc"_doc
  );

  dbg_info
      .def("find_function",
           nb::overload_cast<std::string_view>(&DebugInfo::find_function,
                                               nb::const_),
           R"doc(
           Try to find the function with the given name (mangled or not)

           .. code-block:: python

               info: lief.dwarf.DebugInfo = ...
               if func := info.find_function("_ZNSt6localeD1Ev"):
                   print("Found")
               if func := info.find_function("std::locale::~locale()"):
                   print("Found")
           )doc"_doc,
           "name"_a, nb::keep_alive<0, 1>())

      .def("find_function",
           nb::overload_cast<uint64_t>(&DebugInfo::find_function, nb::const_),
           R"doc(
           Try to find the function at the given **virtual** address.
           )doc"_doc,
           "addr"_a, nb::keep_alive<0, 1>())

      .def("find_variable",
           nb::overload_cast<uint64_t>(&DebugInfo::find_variable, nb::const_),
           R"doc(
           Try to find the (static) variable at the given virtual address.
           )doc"_doc,
           "addr"_a, nb::keep_alive<0, 1>())

      .def("find_variable",
           nb::overload_cast<std::string_view>(&DebugInfo::find_variable,
                                               nb::const_),
           R"doc(
           Try to find the variable with the given name. This name can be mangled or not.
           )doc"_doc,
           "name"_a, nb::keep_alive<0, 1>())

      .def("find_type",
           nb::overload_cast<std::string_view>(&DebugInfo::find_type, nb::const_),
           "Try to find the type with the given name."_doc, "name"_a,
           nb::keep_alive<0, 1>())

      .def_prop_ro(
          "compilation_units",
          [](DebugInfo& self) {
            auto units = LIEF::py::owning_range(self.compilation_units());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<dw::DebugInfo>(), "compilation_units_it", units.begin(),
                units.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          "Iterator on the CompilationUnit embedded in this dwarf"_doc
      );
}

}
