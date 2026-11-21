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
#include "LIEF/runtime/Host.hpp"
#include "runtime/pyRuntime.hpp"

#include "nanobind/stl/string.h"

namespace LIEF::runtime::py {
template<>
void create<Host>(nb::module_& m) {
  nb::class_<Host> obj(m, "Host", "This class represents the current host."_doc);

  obj.def_prop_ro_static(
         "name", [](nb::handle) { return Host::name(); },
         "The machine hostname"_doc
  )

      .def_prop_ro_static(
          "home_dir", [](nb::handle) { return Host::home_dir(); }, R"doc(
          The user home dir (e.g. ``/home/romain`` or ``C:\Users\romain``)
          )doc"_doc
      )

      .def_prop_ro_static(
          "tmp_dir", [](nb::handle) { return Host::tmp_dir(); }, R"doc(
          Temporary directory.

          This function looks at the environment variables to determine the suitable
          temp directory (e.g. ``TEMP``, ``TMPDIR``)
          )doc"_doc
      )

      .def_prop_ro_static(
          "config_dir", [](nb::handle) { return Host::config_dir(); },
          "The directory to store user-specific configuration"_doc
      )

      .def_prop_ro_static(
          "cache_dir", [](nb::handle) { return Host::cache_dir(); }, R"doc(
          The directory where software should store their cache files
          (e.g. ``$HOME/.cache``)
          )doc"_doc
      );
}

}
