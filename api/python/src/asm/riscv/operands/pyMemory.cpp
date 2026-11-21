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
#include "LIEF/asm/riscv/operands/Memory.hpp"
#include "asm/riscv/init.hpp"

namespace LIEF::assembly::riscv::py {
template<>
void create<riscv::operands::Memory>(nb::module_& m) {
  nb::class_<riscv::operands::Memory, riscv::Operand> obj(
      m, "Memory",
      R"doc(
      This class represents a memory operand.

      .. code-block:: text

        lw   a0, 8(sp)
                 |  |
                 |  +----> Base: sp
                 |
                 +-------> Displacement: 8
      )doc"_doc
  );

  obj.attr("__match_args__") = nb::make_tuple("base", "displacement");

  obj.def_prop_ro("base", &operands::Memory::base,
                  R"doc(
                  The base register.

                  For ``lw a0, 8(sp)`` it would return ``sp``.
                  )doc"_doc)
      .def_prop_ro("displacement", &operands::Memory::displacement,
                   R"doc(
                   The displacement value.

                   For ``lw a0, 8(sp)`` it would return ``8``.
                   )doc"_doc);
}
}
