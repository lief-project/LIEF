/* Copyright 2026 R. Thomas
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
#include "LIEF/runtime/android/Property.hpp"
#include "runtime/pyRuntime.hpp"

#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>

namespace LIEF::runtime::android::py {

template<>
void create<Property>(nb::module_& m) {
  nb::class_<Property> obj(m, "Property",
                           R"doc(
                           This class represents an Android system property such as ``ro.boot.hardware``.
                           )doc"_doc);

  obj.def_prop_ro("name", &Property::name,
                  "Name of the property (e.g. ``ro.boot.hardware``)"_doc)

      .def_prop_ro("value", &Property::value,
                   "Value associated with the property"_doc)

      .def_prop_ro("serial", &Property::serial,
                   "Serial number of the property."_doc)

      .LIEF_DEFAULT_STR(Property);
}

}
