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
#include "asm/init.hpp"
#include "asm/pyAssembly.hpp"

#include "asm/aarch64/init.hpp"
#include "asm/arm/init.hpp"
#include "asm/ebpf/init.hpp"
#include "asm/mips/init.hpp"
#include "asm/powerpc/init.hpp"
#include "asm/riscv/init.hpp"
#include "asm/x86/init.hpp"

namespace LIEF::assembly {
class Engine;
class Instruction;
class AssemblerConfig;
}

namespace LIEF::assembly::py {
void init(nb::module_& m) {
  nb::module_ mod = m.def_submodule("assembly");

  create<LIEF::assembly::Engine>(mod);
  create<LIEF::assembly::Instruction>(mod);
  create<LIEF::assembly::AssemblerConfig>(mod);

  aarch64::py::init(mod);
  x86::py::init(mod);
  arm::py::init(mod);
  ebpf::py::init(mod);
  powerpc::py::init(mod);
  mips::py::init(mod);
  riscv::py::init(mod);
}
}
