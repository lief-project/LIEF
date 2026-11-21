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
#include "LIEF/ObjC/DeclOpt.hpp"
#include "ObjC/pyObjC.hpp"

namespace LIEF::objc::py {
template<>
void create<DeclOpt>(nb::module_& m) {
  nb::class_<DeclOpt>(m, "DeclOpt",
                      R"doc(
                      This structure wraps options to tweak the generated output of
                      functions like :func:`lief.objc.Metadata.to_decl`
                      )doc"_doc)
      .def(nb::init<>())
      .def_rw("show_annotations", &DeclOpt::show_annotations,
              "Whether annotations like method's address should be printed."_doc);
}

}
