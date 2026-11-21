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
#include "LIEF/asm/aarch64/operands/Immediate.hpp"
#include "asm/aarch64/init.hpp"

namespace LIEF::assembly::aarch64::py {
template<>
void create<aarch64::operands::Immediate>(nb::module_& m) {
  nb::class_<aarch64::operands::Immediate, aarch64::Operand> obj(
      m, "Immediate",
      R"doc(
      This class represents an immediate operand (i.e. a constant)
      For instance:

      .. code-block:: text

        mov x0, #8;
                 |
                 +---> Immediate(8)
      )doc"_doc
  );

  obj.attr("__match_args__") = nb::make_tuple("value");

  obj.def_prop_ro("value", &operands::Immediate::value,
                  "The constant value wrapped by this operand"_doc);
}
}
