/* Copyright 2025 - 2026 R. Thomas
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
#include "LIEF/DWARF/editor/BaseType.hpp"

#include "DWARF/pyDwarf.hpp"

namespace LIEF::dwarf::py {
template<>
void create<dw::editor::BaseType>(nb::module_& m) {
  nb::class_<dw::editor::BaseType, dw::editor::Type> BT(
      m, "BaseType",
      "This class represents a primitive type like ``int, char``."_doc
  );

  using ENCODING = dw::editor::BaseType::ENCODING;
  nb::enum_<ENCODING>(BT, "ENCODING")
      .value("NONE", ENCODING::NONE)
      .value("ADDRESS", ENCODING::ADDRESS)
      .value("SIGNED", ENCODING::SIGNED)
      .value("SIGNED_CHAR", ENCODING::SIGNED_CHAR)
      .value("UNSIGNED", ENCODING::UNSIGNED)
      .value("UNSIGNED_CHAR", ENCODING::UNSIGNED_CHAR)
      .value("BOOLEAN", ENCODING::BOOLEAN)
      .value("FLOAT", ENCODING::FLOAT);
}

}
