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
#include "LIEF/runtime/Memory.hpp"
#include "LIEF/runtime/MemoryLayout.hpp"
#include "runtime/pyRuntime.hpp"

#include <nanobind/make_iterator.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>

#include "pyOwningIterator.hpp"

namespace LIEF::runtime::py {

template<>
void create<MemoryLayout>(nb::module_& m) {
  nb::class_<MemoryLayout> obj(
      m, "MemoryLayout",
      "This class exposes the memory layout of the current process."_doc
  );

  using Region = MemoryLayout::Region;
  nb::class_<Region>(
      obj, "Region",
      "A contiguous range of memory mapped in the current process."_doc
  )
      .def_prop_ro(
          "name", &Region::name,
          R"doc(
          Name associated with the region: the name or the path of the module
          mapped at this address (e.g. ``libc.so.6``) or the identifier of a
          region that is not backed by a file (e.g. ``[stack]``, ``[heap]``).

          It can be empty for anonymous regions.
          )doc"_doc
      )
      .def_prop_ro("addr", &Region::addr, "Address at which the region starts"_doc)
      .def_prop_ro("size", &Region::size, "Size of the region"_doc)
      .def_prop_ro("end_addr", &Region::end_addr,
                   "Address at which the region ends"_doc)
      .def_prop_ro(
          "permissions",
          [](const Region& self) { return Memory::PERM(self.permissions()); },
          "Permissions of the region."_doc
      )
      .def("contains", &Region::contains, "addr"_a,
           "Whether the given address is within this region"_doc)
      .LIEF_DEFAULT_STR(Region);

  m.def(
      "memory_layout",
      []() {
        auto layout = LIEF::py::owning_range(runtime::memory_layout());
        return nb::make_iterator<nb::rv_policy::take_ownership>(
            nb::type<Region>(), "memory_layout_iterator", layout
        );
      },
      "Return an iterator over the memory layout of the current process"_doc
  );
}

}
