/* Copyright 2021 - 2026 R. Thomas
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
#include "LIEF/DEX/Class.hpp"
#include "LIEF/DEX/Field.hpp"

#include "DEX/pyDEX.hpp"

#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/vector.h>

namespace LIEF::DEX::py {

template<>
void create<Field>(nb::module_& m) {

  nb::class_<Field, LIEF::Object>(m, "Field", "DEX Field representation"_doc)
      .def_prop_ro("name", &Field::name, "Field's name"_doc)

      .def_prop_ro("index", &Field::index,
                   "Original DEX file index of the field"_doc)

      .def_prop_ro("has_class", &Field::has_class,
                   "True if a class is associated with this field"_doc)

      .def_prop_ro("cls", nb::overload_cast<>(&Field::cls),
                   ":class:`~lief.DEX.Class` associated with this field"_doc)

      .def_prop_ro("is_static", &Field::is_static,
                   "True if the field is static"_doc)

      .def_prop_ro("type", nb::overload_cast<>(&Field::type),
                   ":class:`~lief.DEX.Type` of this field"_doc,
                   nb::rv_policy::reference_internal)

      .def_prop_ro("access_flags",
                   nb::overload_cast<>(&Field::access_flags, nb::const_),
                   "List of :class:`~lief.DEX.ACCESS_FLAGS`"_doc)

      .def("has", nb::overload_cast<ACCESS_FLAGS>(&Field::has, nb::const_),
           "Check if the given :class:`~lief.DEX.ACCESS_FLAGS` is present"_doc,
           "flag"_a)

      .LIEF_DEFAULT_STR(Field);
}
}
