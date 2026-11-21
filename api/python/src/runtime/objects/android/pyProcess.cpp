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
#include "LIEF/runtime/android/Process.hpp"
#include "runtime/pyRuntime.hpp"

#include "nanobind/stl/string.h"
#include "nanobind/stl/vector.h"
#include <nanobind/stl/optional.h>

namespace LIEF::runtime::android::py {

template<>
void create<Process>(nb::module_& m) {
  nb::class_<Process, runtime::Process> obj(
      m, "Process",
      "This class exposes Android-specific API for the current process."_doc
  );

  obj.def_prop_ro_static(
         "cmdline", [](nb::handle) { return Process::cmdline(); },
         "Return the content of ``/proc/cmdline``"_doc
  )

      .def_static(
          "get_system_property", &Process::get_system_property, "name"_a,
          R"doc(
          Return the value of the Android system property with the given ``name``
          (e.g. ``ro.build.version.sdk``).
          )doc"_doc
      )

      .def_prop_ro_static(
          "properties", [](nb::handle) { return Process::properties(); },
          R"doc(
          Return all the Android system properties as a list of
          :class:`~lief.runtime.android.Property`.
          )doc"_doc
      );
}

}
