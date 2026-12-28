/* Copyright 2017 - 2026 R. Thomas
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
#include "LIEF/DEX/Class.hpp" // IWYU pragma: keep
#include "LIEF/DEX/Field.hpp" // IWYU pragma: keep
#include "LIEF/DEX/File.hpp"
#include "LIEF/DEX/Method.hpp"    // IWYU pragma: keep
#include "LIEF/DEX/Prototype.hpp" // IWYU pragma: keep
#include "LIEF/DEX/Type.hpp"      // IWYU pragma: keep
#include <string_view>

#include "DEX/pyDEX.hpp"
#include "pyIterator.hpp"

#include "typing/StrOrPath.hpp"
#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>
#include <nanobind/stl/vector.h>

namespace LIEF::DEX::py {

template<>
void create<File>(nb::module_& m) {
  using namespace LIEF::py;

  nb::class_<File, Object> file(m, "File", "DEX File representation"_doc);

  init_ref_iterator<File::it_classes>(file, "it_classes");
  init_ref_iterator<File::it_methods>(file, "it_methods");
  init_ref_iterator<File::it_strings>(file, "it_strings");
  init_ref_iterator<File::it_types>(file, "it_types");
  init_ref_iterator<File::it_prototypes>(file, "it_prototypes");
  init_ref_iterator<File::it_fields>(file, "it_fields");

  file.def_prop_ro("version", &File::version, "Dex version"_doc)

      .def_prop_ro("header", nb::overload_cast<>(&File::header, nb::const_),
                   "Dex File :class:`~lief.DEX.Header`"_doc,
                   nb::rv_policy::reference_internal)

      .def_prop_ro("classes", nb::overload_cast<>(&File::classes),
                   "Iterator over Dex :class:`~lief.DEX.Class`"_doc,
                   nb::keep_alive<0, 1>())

      .def("has_class", &File::has_class,
           "Check if a class with a name given in parameter exists"_doc,
           "classname"_a)

      .def("get_class", nb::overload_cast<std::string_view>(&File::get_class),
           "classname"_a, nb::rv_policy::reference_internal)

      .def("get_class", nb::overload_cast<size_t>(&File::get_class), "classname"_a,
           nb::rv_policy::reference_internal)

      .def_prop_ro("methods", nb::overload_cast<>(&File::methods),
                   "Iterator over Dex :class:`~lief.DEX.Method`"_doc,
                   nb::keep_alive<0, 1>())

      .def_prop_ro("fields", nb::overload_cast<>(&File::fields),
                   "Iterator over Dex :class:`~lief.DEX.Field`"_doc,
                   nb::keep_alive<0, 1>())

      .def_prop_ro("strings", nb::overload_cast<>(&File::strings),
                   "Iterator over Dex strings"_doc, nb::keep_alive<0, 1>())

      .def_prop_ro("types", nb::overload_cast<>(&File::types),
                   "Iterator over Dex :class:`~lief.DEX.Type`"_doc,
                   nb::keep_alive<0, 1>())

      .def_prop_ro("prototypes", nb::overload_cast<>(&File::prototypes),
                   "Iterator over Dex :class:`~lief.DEX.Prototype`"_doc,
                   nb::keep_alive<0, 1>())

      .def_prop_ro("map", nb::overload_cast<>(&File::map, nb::const_),
                   "Dex :class:`~lief.DEX.MapList`"_doc)

      .def("raw", &File::raw, "Original raw file"_doc, "deoptimize"_a = true)

      .def_prop_rw("name", nb::overload_cast<>(&File::name, nb::const_),
                   nb::overload_cast<std::string_view>(&File::name),
                   "Name of the dex file"_doc)

      .def_prop_rw("location", nb::overload_cast<>(&File::location, nb::const_),
                   nb::overload_cast<std::string_view>(&File::location),
                   "Original location of the dex file"_doc)

      //.def_prop_ro("dex2dex_info",
      //    &File::dex2dex_info)

      .def_prop_ro("dex2dex_json_info", &File::dex2dex_json_info)

      .def(
          "save",
          [](const File& self, typing::StrOrPath output, bool deoptimize) {
            const std::string path = self.save(output.to_string(), deoptimize);
            return nb::steal<nb::str>(
                PyUnicode_DecodeFSDefaultAndSize(path.data(), path.size())
            );
          },
          "Save the **original** file into the file given in first parameter"_doc,
          "output"_a = "", "deoptimize"_a = true
      )

      .LIEF_DEFAULT_STR(File);
}

}
