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
#include "LIEF/asm/mips/operands/Register.hpp"
#include "asm/mips/init.hpp"

namespace LIEF::assembly::mips::py {
template<>
void create<mips::operands::Register>(nb::module_& m) {
  nb::class_<mips::operands::Register, mips::Operand> obj(
      m, "Register",
      R"doc(
      This class represents a register operand.

      For instance:

      .. code-block:: text

        move $4, $5
              |   |
              |   +---------> Register($5)
              |
              +-------------> Register($4)
      )doc"_doc
  );

  obj.attr("__match_args__") = nb::make_tuple("value");

  obj.def_prop_ro(
      "value", &mips::operands::Register::value,
      "The effective :class:`lief.assembly.mips.REG` wrapped by this operand"_doc
  );
}
}
