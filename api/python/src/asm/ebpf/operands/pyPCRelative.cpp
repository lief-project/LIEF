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
#include "LIEF/asm/ebpf/operands/PCRelative.hpp"
#include "asm/ebpf/init.hpp"

namespace LIEF::assembly::ebpf::py {
template<>
void create<ebpf::operands::PCRelative>(nb::module_& m) {
  nb::class_<ebpf::operands::PCRelative, ebpf::Operand> obj(
      m, "PCRelative",
      R"doc(
      This class represents a PC-relative operand.

      .. code-block:: text

        if r1 == 0 goto +5
                        |
                        v
                PC Relative operand
      )doc"_doc
  );

  obj.attr("__match_args__") = nb::make_tuple("value");

  obj.def_prop_ro(
      "value", &ebpf::operands::PCRelative::value,
      "The effective value that is relative to the current ``pc`` register"_doc
  );
}
}
