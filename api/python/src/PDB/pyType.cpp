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
#include "LIEF/PDB/Type.hpp"
#include "PDB/pyPDB.hpp"

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>

namespace LIEF::pdb::types {
class Simple;
class Array;
class BitField;
class ClassLike;
class Enum;
class Function;
class Modifier;
class Pointer;
class Union;
}

namespace LIEF::pdb::py {
template<>
void create<pdb::Type>(nb::module_& m) {
  nb::module_ types = m.def_submodule("types", "PDB Types"_doc);
  nb::class_<pdb::Type> type(m, "Type", R"doc()doc"_doc);

  nb::enum_<Type::KIND>(type, "KIND")
      .value("UNKNOWN", Type::KIND::UNKNOWN)
      .value("CLASS", Type::KIND::CLASS)
      .value("POINTER", Type::KIND::POINTER)
      .value("SIMPLE", Type::KIND::SIMPLE)
      .value("ENUM", Type::KIND::ENUM)
      .value("FUNCTION", Type::KIND::FUNCTION)
      .value("MODIFIER", Type::KIND::MODIFIER)
      .value("BITFIELD", Type::KIND::BITFIELD)
      .value("ARRAY", Type::KIND::ARRAY)
      .value("UNION", Type::KIND::UNION)
      .value("STRUCTURE", Type::KIND::STRUCTURE)
      .value("INTERFACE", Type::KIND::INTERFACE);

  type.def_prop_ro("kind", &pdb::Type::kind,
                   "Discriminator for the type's subclasses"_doc)

      .def_prop_ro("name", &pdb::Type::name, "Type's name (if present)"_doc)

      .def_prop_ro(
          "size", &pdb::Type::size,
          R"doc(
          Size of the type. This size should match the value of ``sizeof(...)``
          applied to this type.
          )doc"_doc
      )

      .def(
          "to_decl",
          [](const pdb::Type& self, const DeclOpt* opt) {
            return opt ? self.to_decl(*opt) : self.to_decl();
          },
          "Generates a C/C++ definition for this type"_doc,
          "opt"_a.none() = nb::none()
      );

  create<pdb::types::Simple>(types);
  create<pdb::types::Array>(types);
  create<pdb::types::BitField>(types);
  create<pdb::types::ClassLike>(types);
  create<pdb::types::Enum>(types);
  create<pdb::types::Function>(types);
  create<pdb::types::Modifier>(types);
  create<pdb::types::Pointer>(types);
  create<pdb::types::Union>(types);
}
}
