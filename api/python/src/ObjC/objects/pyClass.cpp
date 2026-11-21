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
#include "LIEF/ObjC/Class.hpp"
#include "ObjC/pyObjC.hpp"

#include <nanobind/make_iterator.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/unique_ptr.h>

#include "pyOwningIterator.hpp"

namespace LIEF::objc::py {
template<>
void create<objc::Class>(nb::module_& m) {
  nb::class_<objc::Class> clazz(
      m, "Class", "This class represents an Objective-C class (``@interface``)"_doc
  );
  clazz.def_prop_ro("name", &objc::Class::name, "Name of the class"_doc)
      .def_prop_ro("demangled_name", &objc::Class::demangled_name,
                   "Demangled name of the class"_doc)
      .def_prop_ro(
          "super_class", &objc::Class::super_class,
          R"doc(
          Parent class in case of inheritance.

          This is set **only** when the superclass is defined in the same binary.
          For root classes (e.g. ``NSObject``) or superclasses imported from another
          image, it is ``None`` even though :attr:`super_name` /
          :attr:`demangled_super_name` may still be resolved.
          )doc"_doc,
          nb::keep_alive<0, 1>()
      )
      .def_prop_ro(
          "super_name", &objc::Class::super_name,
          R"doc(
          (raw) name of the superclass (empty for root classes or when it could not
          be resolved).
          )doc"_doc
      )
      .def_prop_ro("demangled_super_name", &objc::Class::demangled_super_name,
                   "Demangled name of the superclass."_doc)
      .def_prop_ro("is_meta", &objc::Class::is_meta,
                   R"doc(

                   )doc"_doc)
      .def_prop_ro(
          "methods",
          [](objc::Class& self) {
            auto methods = LIEF::py::owning_range(self.methods());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<objc::Class>(), "methods_it", methods.begin(),
                methods.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          "Iterator over the different methods defined by this class."_doc
      )
      .def_prop_ro(
          "protocols",
          [](objc::Class& self) {
            auto protocols = LIEF::py::owning_range(self.protocols());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<objc::Class>(), "protocols_it", protocols.begin(),
                protocols.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          "Iterator over the different protocols implemented by this class."_doc
      )
      .def_prop_ro(
          "properties",
          [](objc::Class& self) {
            auto properties = LIEF::py::owning_range(self.properties());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<objc::Class>(), "properties_it", properties.begin(),
                properties.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(), "Iterator over the properties of this class."_doc
      )
      .def_prop_ro(
          "ivars",
          [](objc::Class& self) {
            auto ivars = LIEF::py::owning_range(self.ivars());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<objc::Class>(), "ivars_it", ivars.begin(), ivars.end(),
                nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          R"doc(
          Iterator over the different instance variables defined in this class.
          )doc"_doc
      )
      .def("to_decl", &Class::to_decl,
           R"doc(
           Generate a header-like string for this specific class.

           The generated output can be configured with the provided :class:`~.DeclOpt`
           parameter.
           )doc"_doc,
           "opt"_a = DeclOpt());
}

}
