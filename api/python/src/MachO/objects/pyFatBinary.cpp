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
#include "typing/StrOrPath.hpp"
#include <nanobind/stl/string.h>
#include <nanobind/stl/unique_ptr.h>
#include <nanobind/stl/vector.h>
#include <memory>

#include "LIEF/MachO/Binary.hpp"
#include "LIEF/MachO/FatBinary.hpp"

#include "MachO/pyMachO.hpp"
#include "pyBinaryIterator.hpp"
#include "pyIterator.hpp"

namespace LIEF::MachO::py {

template<>
void create<FatBinary>(nb::module_& m) {
  using namespace LIEF::py;

  nb::class_<FatBinary> fat(m, "FatBinary",
                            R"delim(
                            Class which represents a Mach-O (fat) binary
                            This object is also used for representing Mach-O binaries that are **NOT FAT**
                            )delim"_doc);

  init_ref_iterator<BinaryIterator>(fat, "it_binaries");

  fat.def_static(
         "create",
         [](FatBinary::binaries_t binaries)
             -> nb::typed<nb::object, std::unique_ptr<FatBinary>> {
           nb::object owner = nb::cast(FatBinary::create(std::move(binaries)));
           if (owner.is_none()) {
             return owner;
           }

           for (Binary& binary : nb::cast<FatBinary&>(owner)) {
             if (auto obj = nb::find(&binary); obj.is_valid()) {
               nb::keep_alive_obj(obj, owner);
               nb::inst_set_state(obj, /*ready=*/true, /*destruct=*/false);
             }
           }
           return owner;
         },
         R"delim(
         Create a :class:`~lief.MachO.FatBinary` from the provided list of
         :class:`~lief.MachO.Binary` objects.

         The binaries **must** target different architectures (i.e. unique
         cpu_type / cpu_subtype pairs). If a duplicate architecture is detected,
         this function returns None.
         )delim"_doc,
         "binaries"_a
  )

      .def_prop_ro("size", &FatBinary::size,
                   "Number of :class:`~lief.MachO.Binary` registered"_doc)

      .def(
          "at", nb::overload_cast<size_t>(&FatBinary::at),
          "Return the :class:`~lief.MachO.Binary` at the given index or None if it is not present"_doc,
          "index"_a, nb::rv_policy::reference_internal
      )

      .def(
          "take",
          [](FatBinary& self, Header::CPU_TYPE cpu) {
            std::unique_ptr<Binary> binary = self.take(cpu);
            if (binary == nullptr) {
              return binary;
            }

            if (nb::object obj = nb::find(*binary); obj.is_valid()) {
              nb::inst_set_state(obj, /*ready=*/true, /*destruct=*/true);
              [[maybe_unused]] auto _ = binary.release();
              return nb::cast<std::unique_ptr<Binary>>(obj);
            }
            return binary;
          },
          R"delim(
          Remove and return the first :class:`~lief.MachO.Binary` that matches
          the given :class:`~lief.MachO.Header.CPU_TYPE`, or None if absent.
          )delim"_doc,
          "cpu"_a, nb::lock_self()
      )

      .def(
          "write",
          [](FatBinary& fat, typing::StrOrPath path) {
            fat.write(path.to_string());
          },
          "Build a Mach-O universal binary"_doc, "filename"_a, nb::lock_self()
      )

      .def("raw", &FatBinary::raw,
           "Build a Mach-O universal binary and return its bytes"_doc,
           nb::lock_self())

      .def("get", nb::overload_cast<Header::CPU_TYPE>(&FatBinary::get),
           "Gets the :class:`~.Binary` that matches the given architecture"_doc,
           nb::rv_policy::reference_internal)

      .def("__len__", &FatBinary::size)

      .def("__getitem__", nb::overload_cast<size_t>(&FatBinary::operator[]),
           nb::rv_policy::reference_internal)

      .def("__getitem__",
           nb::overload_cast<Header::CPU_TYPE>(&FatBinary::operator[]),
           nb::rv_policy::reference_internal)

      .def(
          "__iter__",
          [](FatBinary& self) {
            return BinaryIterator{[&self] { return self.begin(); }};
          },
          nb::keep_alive<0, 1>()
      )

      .LIEF_DEFAULT_STR(FatBinary);
}
}
