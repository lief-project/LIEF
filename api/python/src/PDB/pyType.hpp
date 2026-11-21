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
#pragma once
// nanobind uses this type_hook implicitly
// IWYU pragma: always_keep

#include <nanobind/nanobind.h>

#include "LIEF/PDB/types/Array.hpp"
#include "LIEF/PDB/types/BitField.hpp"
#include "LIEF/PDB/types/ClassLike.hpp"
#include "LIEF/PDB/types/Enum.hpp"
#include "LIEF/PDB/types/Function.hpp"
#include "LIEF/PDB/types/Modifier.hpp"
#include "LIEF/PDB/types/Pointer.hpp"
#include "LIEF/PDB/types/Simple.hpp"
#include "LIEF/PDB/types/Union.hpp"

namespace nanobind::detail {
template<>
struct type_hook<LIEF::pdb::Type> {
  static const std::type_info* get(const LIEF::pdb::Type* src) {
    using namespace LIEF::pdb::types;
    if (src) {
      if (Simple::classof(src)) {
        return &typeid(Simple);
      }

      if (Array::classof(src)) {
        return &typeid(Array);
      }

      if (BitField::classof(src)) {
        return &typeid(BitField);
      }

      if (Class::classof(src)) {
        return &typeid(Class);
      }

      if (Structure::classof(src)) {
        return &typeid(Structure);
      }

      if (Interface::classof(src)) {
        return &typeid(Interface);
      }

      if (Enum::classof(src)) {
        return &typeid(Enum);
      }

      if (Function::classof(src)) {
        return &typeid(Function);
      }

      if (Modifier::classof(src)) {
        return &typeid(Modifier);
      }

      if (Pointer::classof(src)) {
        return &typeid(Pointer);
      }

      if (Union::classof(src)) {
        return &typeid(Union);
      }
    }
    return &typeid(LIEF::pdb::Type);
  }
};
}
