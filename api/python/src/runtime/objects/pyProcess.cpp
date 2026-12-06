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
#include "LIEF/runtime/Process.hpp"
#include "pyErr.hpp"
#include "runtime/pyRuntime.hpp"

#include "nanobind/stl/string.h"
#include "nanobind/stl/unordered_map.h"
#include <nanobind/stl/optional.h>

namespace LIEF::runtime::py {
template<>
void create<Process>(nb::module_& m) {
  nb::class_<Process> obj(
      m, "Process",
      R"doc(
      This class represents the current process and provides functions to query
      process-level information.
      )doc"_doc
  );

  nb::class_<Process::EnvVars>(obj, "EnvVars",
                               "This structure wraps environment variables"_doc)
      .def_rw("vars", &Process::EnvVars::vars);

  obj.def_prop_ro_static(
         "pid", [](nb::handle) { return Process::pid(); },
         "Get the Process ID of the current process."_doc
  )

      .def_prop_ro_static(
          "tid", [](nb::handle) { return Process::tid(); },
          "Get the Thread ID of the current thread."_doc
      )

      .def_prop_ro_static(
          "arch", [](nb::handle) { return Process::arch(); },
          "Return the target architecture of the current process."_doc
      )

      .def_prop_ro_static(
          "page_size", [](nb::handle) { return Process::page_size(); }, R"doc(
          Return the number of bytes in a memory page.

          For instance:
          * ``0x1000`` (4096 bytes) for x86_64
          * ``0x4000`` (16384 bytes) for ARM64
          )doc"_doc
      )

      .def_prop_ro_static(
          "platform", [](nb::handle) { return Process::platform(); },
          "Return the target platform of the current process."_doc
      )

      .def_static(
          "get_env", &Process::get_env,
          "Return the environment variable associated with the given key"_doc,
          "key"_a
      )

      .def_prop_ro_static(
          "envs", [](nb::handle) { return Process::get_envs(); },
          "Return the environment variables present in the current process"_doc
      )

      .def_static(
          "peak_rss",
          [] {
            return LIEF::py::error_or(nb::overload_cast<>(&Process::peak_rss));
          },
          R"doc(
          Return the largest amount of physical memory the process has had
          resident (in bytes).
          )doc"_doc
      )

      .def_static(
          "peak_rss",
          [](int32_t pid) {
            return LIEF::py::error_or(
                nb::overload_cast<int32_t>(&Process::peak_rss), pid
            );
          },
          "Same as :meth:`~.peak_rss` but for the process given from the pid parameter"_doc,
          "pid"_a
      );
}

}
