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
#include "LIEF/asm/powerpc/operands/Register.hpp"
#include "asm/powerpc/init.hpp"

namespace LIEF::assembly::powerpc::py {
template<>
void create<powerpc::operands::Register>(nb::module_& m) {
  nb::class_<powerpc::operands::Register, powerpc::Operand> obj(
      m, "Register",
      R"doc(
      This class represents a register operand.

      For instance:

      .. code-block:: text

        add 3, 4, 5
             |  |  |
             |  |  +---------> Register(5)
             |  +------------> Register(4)
             +---------------> Register(3)
      )doc"_doc
  );

  obj.attr("__match_args__") = nb::make_tuple("value");

  obj.def_prop_ro(
      "value", &powerpc::operands::Register::value,
      R"doc(
      The effective :class:`lief.assembly.powerpc.REG` wrapped by this operand
      )doc"_doc
  );
}
}
