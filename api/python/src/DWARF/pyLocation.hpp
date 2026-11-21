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
#ifndef PY_LIEF_DWARF_LOCATION_H
#define PY_LIEF_DWARF_LOCATION_H
// nanobind uses this type_hook implicitly
// IWYU pragma: always_keep

#include "LIEF/DWARF/Location.hpp"

#include <typeinfo>

#include <nanobind/nanobind.h>

namespace nanobind::detail {
template<>
struct type_hook<LIEF::dwarf::Location> {
  static const std::type_info* get(const LIEF::dwarf::Location* src) {
    namespace dw = LIEF::dwarf;
    if (src == nullptr) {
      return &typeid(dw::Location);
    }
    switch (src->type) {
      case dw::Location::Type::REG: return &typeid(dw::RegisterLoc);
      case dw::Location::Type::ADDRESS: return &typeid(dw::AddressLoc);
      case dw::Location::Type::FRAME_BASE: return &typeid(dw::FrameBaseLoc);
      case dw::Location::Type::REGISTER_OFFSET:
        return &typeid(dw::RegisterOffsetLoc);
      case dw::Location::Type::EXPRESSION: return &typeid(dw::ExpressionLoc);
      case dw::Location::Type::UNAVAILABLE: return &typeid(dw::UnavailableLoc);
      case dw::Location::Type::COMPOSITE: return &typeid(dw::CompositeLocation);
      case dw::Location::Type::UNKNOWN: break;
    }
    return &typeid(dw::Location);
  }
};
}

#endif
