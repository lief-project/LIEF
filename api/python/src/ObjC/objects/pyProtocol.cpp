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
#include "LIEF/ObjC/Protocol.hpp"
#include "ObjC/pyObjC.hpp"

#include <nanobind/make_iterator.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/unique_ptr.h>

#include "pyOwningIterator.hpp"

namespace LIEF::objc::py {
template<>
void create<objc::Protocol>(nb::module_& m) {
  nb::class_<objc::Protocol> protocol(
      m, "Protocol", "This class represents an Objective-C ``@protocol``"_doc
  );

  protocol
      .def_prop_ro("mangled_name", &objc::Protocol::mangled_name,
                   "Mangled name of the protocol"_doc)

      .def_prop_ro(
          "protocols",
          [](objc::Protocol& self) {
            auto protocols = LIEF::py::owning_range(self.protocols());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<objc::Protocol>(), "protocols_it", protocols.begin(),
                protocols.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          R"doc(
          Iterator over the protocols adopted by this protocol (e.g. the
          ``<Bar, Baz>`` in ``@protocol Foo <Bar, Baz>``).
          )doc"_doc
      )

      .def_prop_ro(
          "optional_methods",
          [](objc::Protocol& self) {
            auto methods = LIEF::py::owning_range(self.optional_methods());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<objc::Protocol>(), "optional_methods_it", methods.begin(),
                methods.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          "Iterator over the methods that could be overridden"_doc
      )
      .def_prop_ro(
          "required_methods",
          [](objc::Protocol& self) {
            auto methods = LIEF::py::owning_range(self.required_methods());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<objc::Protocol>(), "required_methods_it", methods.begin(),
                methods.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          "Iterator over the methods of this protocol that must be implemented"_doc
      )
      .def_prop_ro(
          "properties",
          [](objc::Protocol& self) {
            auto props = LIEF::py::owning_range(self.properties());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<objc::Protocol>(), "properties_it", props.begin(),
                props.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          "Iterator over the properties defined in this protocol"_doc
      )

      .def("to_decl", &Protocol::to_decl,
           R"doc(
           Generate a header-like string for this specific protocol.

           The generated output can be configured with the provided :class:`~.DeclOpt`
           parameter.
           )doc"_doc,
           "opt"_a = DeclOpt());
}

}
