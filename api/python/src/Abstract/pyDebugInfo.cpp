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
#include "Abstract/init.hpp"
#include "LIEF/Abstract/DebugInfo.hpp"
#include "pyLIEF.hpp"

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>

#include "enums_wrapper.hpp"

namespace LIEF::py {
template<>
void create<DebugInfo>(nb::module_& m) {
  nb::class_<DebugInfo> dbg_info(
      m, "DebugInfo",
      R"doc(
      This class provides a generic interface for accessing debug information
      from different formats such as DWARF and PDB.

      Users can use this interface to access high-level debug features like
      resolving function addresses.

      See: :class:`~lief.pdb.DebugInfo`, :class:`lief.dwarf.DebugInfo`
      )doc"_doc
  );
  enum_<DebugInfo::FORMAT>(dbg_info, "FORMAT")
      .value("UNKNOWN", DebugInfo::FORMAT::UNKNOWN)
      .value("DWARF", DebugInfo::FORMAT::DWARF)
      .value("PDB", DebugInfo::FORMAT::PDB);

  dbg_info
      .def_prop_ro("format", &DebugInfo::format,
                   "The actual debug format (PDB/DWARF)"_doc)
      .def(
          "find_function_address", &DebugInfo::find_function_address,
          "Attempt to resolve the address of the function specified by ``name``."_doc,
          "name"_a
      );
}

}
