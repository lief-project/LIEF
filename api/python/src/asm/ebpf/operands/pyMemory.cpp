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
#include "LIEF/asm/ebpf/operands/Memory.hpp"
#include "asm/ebpf/init.hpp"

namespace LIEF::assembly::ebpf::py {
template<>
void create<ebpf::operands::Memory>(nb::module_& m) {
  nb::class_<ebpf::operands::Memory, ebpf::Operand> obj(
      m, "Memory",
      R"doc(
      This class represents a memory operand.

      .. code-block:: text

        *(u64 *)(r1 + 8) = r2
                  |    |
                  |    +-----> Displacement: 8
                  |
                  +----------> Base: r1
      )doc"_doc
  );

  obj.attr("__match_args__") = nb::make_tuple("base", "displacement");

  obj.def_prop_ro("base", &operands::Memory::base,
                  R"doc(
                  The base register.

                  For ``*(u64 *)(r1 + 8)`` it would return ``r1``.
                  )doc"_doc)
      .def_prop_ro("displacement", &operands::Memory::displacement,
                   R"doc(
                   The displacement value.

                   For ``*(u64 *)(r1 + 8)`` it would return ``8``.
                   )doc"_doc);
}
}
