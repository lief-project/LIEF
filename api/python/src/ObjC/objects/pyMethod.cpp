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
#include "LIEF/ObjC/Method.hpp"
#include "ObjC/pyObjC.hpp"

#include <nanobind/stl/string.h>

namespace LIEF::objc::py {
template<>
void create<objc::Method>(nb::module_& m) {
  nb::class_<objc::Method> meth(
      m, "Method", "This class represents an Objective-C Method."_doc
  );
  meth.def_prop_ro("name", &objc::Method::name, "Name of the method"_doc)
      .def_prop_ro(
          "mangled_type", &objc::Method::mangled_type,
          R"doc(
          Prototype of the method in its mangled representation (e.g. ``@16@0:8``)
          )doc"_doc
      )
      .def_prop_ro(
          "address", &objc::Method::address,
          "Virtual address where this method is implemented in the binary"_doc
      )
      .def_prop_ro("is_instance", &objc::Method::is_instance,
                   "Whether it's an instance method or not."_doc);
}

}
