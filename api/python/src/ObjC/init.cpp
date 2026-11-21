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
#include "ObjC/init.hpp"
#include "ObjC/pyObjC.hpp"

#include <nanobind/stl/string.h>
#include <nanobind/stl/unique_ptr.h>

namespace LIEF::objc {
class Metadata;
class Class;
class Category;
class IVar;
class Property;
class Method;
class Protocol;
struct DeclOpt;
}

namespace LIEF::objc::py {
void init(nb::module_& m) {
  nb::module_ objc = m.def_submodule("objc");

  create<LIEF::objc::DeclOpt>(objc);
  create<LIEF::objc::Metadata>(objc);
  create<LIEF::objc::Class>(objc);
  create<LIEF::objc::Category>(objc);
  create<LIEF::objc::IVar>(objc);
  create<LIEF::objc::Protocol>(objc);
  create<LIEF::objc::Method>(objc);
  create<LIEF::objc::Property>(objc);
}
}
