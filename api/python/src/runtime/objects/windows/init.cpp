/* Copyright 2017 - 2026 R. Thomas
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
#include "runtime/objects/windows/init.hpp"
#include "runtime/pyRuntime.hpp"

namespace LIEF::runtime::windows {
class Module;
class Host;
class Process;
class PEB;
class LdrDataTableEntry;
}

namespace LIEF::runtime::windows::py {
void init_injector(nb::module_& m);

void init(nb::module_& m) {
  nb::module_ win_mod = m.def_submodule("windows");

  create<LIEF::runtime::windows::Module>(win_mod);
  create<LIEF::runtime::windows::Host>(win_mod);
  create<LIEF::runtime::windows::LdrDataTableEntry>(win_mod);
  create<LIEF::runtime::windows::PEB>(win_mod);
  create<LIEF::runtime::windows::Process>(win_mod);

  init_injector(win_mod);
}
}
