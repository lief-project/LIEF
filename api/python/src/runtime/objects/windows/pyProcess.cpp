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
#include "LIEF/runtime/windows/PEB.hpp"
#include "LIEF/runtime/windows/Process.hpp"
#include "runtime/pyRuntime.hpp"

#include <nanobind/stl/unique_ptr.h>

namespace LIEF::runtime::windows::py {

template<>
void create<Process>(nb::module_& m) {
  nb::class_<Process, runtime::Process> obj(
      m, "Process",
      "This class exposes Windows-specific API for the current process."_doc
  );

  obj.def_prop_ro_static(
      "peb", [](nb::handle) { return Process::peb(); },
      R"doc(
      Return an interface over the internal Process Environment Block (PEB) of
      the current process.

      Return ``None`` if the PEB cannot be located.
      )doc"_doc
  );
}

}
