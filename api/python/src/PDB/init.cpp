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
#include "PDB/init.hpp"
#include "PDB/pyPDB.hpp"

#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>

#include "LIEF/PDB/BuildMetadata.hpp"
#include "LIEF/PDB/DebugInfo.hpp"
#include "LIEF/PDB/Type.hpp"

namespace LIEF::pdb::py {
void init(nb::module_& m) {
  nb::module_ pdb = m.def_submodule("pdb");

  pdb.def("load", &LIEF::pdb::load, "Load the PDB from the given path"_doc,
          "path"_a);
  init_utils(m);

  create<LIEF::pdb::BuildMetadata>(pdb);
  create<LIEF::pdb::Type>(pdb);
  create<LIEF::pdb::DebugInfo>(pdb);
  create<LIEF::pdb::PublicSymbol>(pdb);
  create<LIEF::pdb::CompilationUnit>(pdb);
  create<LIEF::pdb::Function>(pdb);
}
}
