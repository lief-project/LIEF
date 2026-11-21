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
#include "LIEF/DWARF/types/ClassLike.hpp"

#include <nanobind/make_iterator.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>
#include <nanobind/stl/vector.h>

#include "pyOwningIterator.hpp"

#include "pyErr.hpp"
#include "pyutils.hpp"

namespace LIEF::dwarf::py {
template<>
void create<dw::types::ClassLike>(nb::module_& m) {
  nb::class_<dw::types::ClassLike, dw::Type> class_like(
      m, "ClassLike",
      R"doc(
      This class abstracts a DWARF aggregate (``DW_TAG_structure_type``,
      ``DW_TAG_class_type``, ``DW_TAG_union_type``).
      )doc"_doc
  );

  nb::class_<dw::types::ClassLike::Member>(
      class_like, "Member",
      "This class represents a class/struct/union attribute."_doc
  )
      .def_prop_ro("name", &dw::types::ClassLike::Member::name,
                   "Name of the member"_doc)

      .def_prop_ro("type", &dw::types::ClassLike::Member::type,
                   "Type of the current member"_doc, nb::keep_alive<0, 1>())

      .def_prop_ro("is_external", &dw::types::ClassLike::Member::is_external,
                   R"doc(
                   )doc"_doc)

      .def_prop_ro("is_declaration", &dw::types::ClassLike::Member::is_declaration,
                   R"doc(
                   )doc"_doc)

      .def_prop_ro(
          "offset",
          [](const dw::types::ClassLike::Member& self) {
            return LIEF::py::value_or_none(&dw::types::ClassLike::Member::offset,
                                           self);
          },
          R"doc(
          Offset of the current member in the struct/union/class

          If the offset can't be resolved it returns None
          )doc"_doc
      )
      .def_prop_ro(
          "bit_offset",
          [](const dw::types::ClassLike::Member& self) {
            return LIEF::py::value_or_none(
                &dw::types::ClassLike::Member::bit_offset, self
            );
          },
          R"doc(
          Offset of the current member in **bits** in the current struct/union/class

          This function differs from :attr:`~.offset` for aggregates using bit-field
          declaration:

          .. code-block:: cpp

              struct S {
                int flag : 4;
                int opt : 1
              };

          Usually, ``offset * 8 == bit_offset``

          If the offset can't be resolved it returns None
          )doc"_doc
      )

      .def_prop_ro(
          "bit_size",
          [](const dw::types::ClassLike::Member& self) {
            return LIEF::py::value_or_none(&dw::types::ClassLike::Member::bit_size,
                                           self);
          },
          R"doc(
          If the current member is a bit-field, this function returns its size in bits.
          )doc"_doc
      );

  class_like
      .def_prop_ro(
          "members", &dw::types::ClassLike::members,
          "Return a list of all the members defined in this class-like type."_doc,
          nb::call_policy<LIEF::py::returns_references_to<1>>()
      )
      .def("find_member", &dw::types::ClassLike::find_member,
           "Try to find the attribute at the given offset"_doc, "offset"_a,
           nb::keep_alive<0, 1>())
      .def_prop_ro(
          "functions",
          [](dw::types::ClassLike& self) {
            auto funcs = LIEF::py::owning_range(self.functions());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<dw::types::ClassLike>(), "functions_it", funcs.begin(),
                funcs.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          "Iterator over the functions defined by the class-like."_doc
      );

  nb::class_<dw::types::Structure, dw::types::ClassLike> Struct(
      m, "Structure",
      R"doc(
      This class represents a DWARF ``struct`` type (``DW_TAG_structure_type``)
      )doc"_doc
  );

  nb::class_<dw::types::Class, dw::types::ClassLike> Class(
      m, "Class",
      "This class represents a DWARF ``class`` type (``DW_TAG_class_type``)"_doc
  );

  nb::class_<dw::types::Union, dw::types::ClassLike> Union(
      m, "Union",
      "This class represents a DWARF ``union`` type (``DW_TAG_union_type``)"_doc
  );


  nb::class_<dw::types::Packed, dw::types::ClassLike> Packed(
      m, "Packed",
      "This class represents a DWARF ``packed`` type (``DW_TAG_packed_type``)"_doc
  );
}

}
