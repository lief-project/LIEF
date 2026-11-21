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
#include "DWARF/pyDwarf.hpp"
#include "DWARF/pyTypes.hpp"
#include "LIEF/DWARF/CompilationUnit.hpp"
#include "LIEF/DebugDeclOpt.hpp"

#include "enums_wrapper.hpp"

#include <nanobind/make_iterator.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>
#include <nanobind/stl/vector.h>

#include "pyOwningIterator.hpp"

namespace LIEF::dwarf::py {
template<>
void create<dw::CompilationUnit>(nb::module_& m) {
  nb::class_<dw::CompilationUnit> CU(
      m, "CompilationUnit", "This class represents a DWARF compilation unit"_doc
  );

  nb::class_<dw::CompilationUnit::Language> Lang(
      CU, "Language",
      R"doc(
      Languages supported by the DWARF (v5) format.
      See: https://dwarfstd.org/languages.html

      Some languages (like C++11, C++17, ..) have a version (11, 17, ...) which
      is stored in a dedicated attribute: :attr:`~.version`
      )doc"_doc
  );

  enum_<dw::CompilationUnit::Language::LANG>(Lang, "LANG")
      .value("UNKNOWN", dw::CompilationUnit::Language::LANG::UNKNOWN)
      .value("C", dw::CompilationUnit::Language::LANG::C)
      .value("CPP", dw::CompilationUnit::Language::LANG::CPP)
      .value("RUST", dw::CompilationUnit::Language::LANG::RUST)
      .value("DART", dw::CompilationUnit::Language::LANG::DART)
      .value("MODULA", dw::CompilationUnit::Language::LANG::MODULA)
      .value("FORTRAN", dw::CompilationUnit::Language::LANG::FORTRAN)
      .value("SWIFT", dw::CompilationUnit::Language::LANG::SWIFT)
      .value("D", dw::CompilationUnit::Language::LANG::D)
      .value("JAVA", dw::CompilationUnit::Language::LANG::JAVA)
      .value("COBOL", dw::CompilationUnit::Language::LANG::COBOL);

  Lang.def_rw("lang", &dw::CompilationUnit::Language::lang, "The language itself")
      .def_rw("version", &dw::CompilationUnit::Language::version,
              "Version of the language (e.g. 17 for C++17)");

  CU.def_prop_ro(
        "name", &dw::CompilationUnit::name,
        R"doc(
        Name of the file associated with this compilation unit (e.g. ``test.cpp``)
        Return an **empty** string if the name is not found or can't be resolved

        This value matches the ``DW_AT_name`` attribute.
        )doc"_doc
  )
      .def_prop_ro(
          "producer", &dw::CompilationUnit::producer,
          R"doc(
          Information about the program (or library) that generated this compilation
          unit. For instance, it can output: ``Debian clang version 17.0.6``.

          It returns an **empty** string if the producer is not present or can't be
          resolved.

          This value matches the ``DW_AT_producer`` attribute.
          )doc"_doc

      )

      .def_prop_ro(
          "compilation_dir", &dw::CompilationUnit::compilation_dir,
          R"doc(
          Return the path to the directory in which the compilation took place for
          compiling this compilation unit (e.g. ``/workdir/build``)

          It returns an **empty** string if the entry is not present or can't be
          resolved.

          This value matches the ``DW_AT_comp_dir`` attribute.
          )doc"_doc
      )

      .def_prop_ro("language", &dw::CompilationUnit::language,
                   R"doc(
                   Original language of this compilation unit.

                   This value matches the ``DW_AT_language`` attribute.
                   )doc"_doc)

      .def_prop_ro(
          "low_address", &dw::CompilationUnit::low_address,
          "Return the lowest virtual address owned by this compilation unit."_doc
      )

      .def_prop_ro(
          "high_address", &dw::CompilationUnit::high_address,
          "Return the highest virtual address owned by this compilation unit"_doc
      )

      .def_prop_ro(
          "size", &dw::CompilationUnit::size,
          R"doc(
          Return the size of the compilation unit according to its range of address.

          If the compilation is fragmented (i.e. there are some address ranges
          between the lowest address and the highest that are not owned by the CU),
          then it returns the sum of **all** the address ranges owned by this CU.

          If the compilation unit is **not** fragmented, then it basically returns
          ``high_address - low_address``.
          )doc"_doc
      )

      .def_prop_ro("ranges", &dw::CompilationUnit::ranges,
                   R"doc(
                   Return a list of address ranges owned by this compilation unit.

                   If the compilation unit owns a contiguous range, it returns
                   **a single** range.
                   )doc"_doc)

      .def("find_function",
           nb::overload_cast<std::string_view>(&dw::CompilationUnit::find_function,
                                               nb::const_),
           R"doc(
           Try to find the function whose name is given in parameter.

           The provided name can be demangled.
           )doc"_doc,
           "name"_a, nb::keep_alive<0, 1>())

      .def("find_function",
           nb::overload_cast<uint64_t>(&dw::CompilationUnit::find_function,
                                       nb::const_),
           R"doc(
           Try to find the function at the given address
           )doc"_doc,
           "addr"_a, nb::keep_alive<0, 1>())

      .def("find_variable",
           nb::overload_cast<uint64_t>(&dw::CompilationUnit::find_variable,
                                       nb::const_),
           R"doc(
           Try to find the variable at the given address
           )doc"_doc,
           "addr"_a, nb::keep_alive<0, 1>())

      .def("find_variable",
           nb::overload_cast<std::string_view>(&dw::CompilationUnit::find_variable,
                                               nb::const_),
           R"doc(
           Try to find the variable with the given name (mangled or not)
           )doc"_doc,
           "name"_a, nb::keep_alive<0, 1>())

      .def_prop_ro(
          "types",
          [](dw::CompilationUnit& self) {
            auto types = LIEF::py::owning_range(self.types());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<dw::CompilationUnit>(), "types_it", types.begin(),
                types.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          R"doc(
          Return an iterator over the different types defined in this
          compilation unit.
          )doc"_doc
      )

      .def_prop_ro(
          "functions",
          [](dw::CompilationUnit& self) {
            auto functions = LIEF::py::owning_range(self.functions());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<dw::CompilationUnit>(), "functions_it", functions.begin(),
                functions.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          R"delim(
          Return an iterator over the functions implemented in this compilation
          unit.

          Note that this iterator only iterates over the functions that have a
          **concrete** implementation in the compilation unit.

          For instance with this code:

          .. code-block:: cpp

            inline const char* get_secret_env() {
              return getenv("MY_SECRET_ENV");
            }

            int main() {
              printf("%s", get_secret_env());
              return 0;
            }

          The iterator will only return **one function** for ``main`` since
          ``get_secret_env`` is inlined and thus, its implementation is located in
          ``main``.
          )delim"_doc
      )

      .def_prop_ro(
          "imported_functions",
          [](dw::CompilationUnit& self) {
            auto imported_functions =
                LIEF::py::owning_range(self.imported_functions());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<dw::CompilationUnit>(), "functions_it",
                imported_functions.begin(), imported_functions.end(),
                nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          R"delim(
          Return an iterator over the functions **imported** in this compilation
          unit **but not** implemented.

          For instance with this code:

          .. code-block:: cpp

            #include <cstdio>
            int main() {
              printf("Hello\n");
              return 0;
            }

          ``printf`` is imported from the standard libc so the function is returned by
          the iterator. On the other hand, ``main()`` is implemented in this
          compilation unit so it is not returned by :attr:`.imported_functions` but
          :attr:`.functions`.
          )delim"_doc
      )

      .def_prop_ro(
          "variables",
          [](dw::CompilationUnit& self) {
            auto variables = LIEF::py::owning_range(self.variables());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<dw::CompilationUnit>(), "vars_it", variables.begin(),
                variables.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          R"delim(
          Return an iterator over the variables defined in any scope
          of this compilation unit:

          .. code-block:: cpp

              static int A = 1; // Returned by the iterator
              static const char* B = "Hello"; // Returned by the iterator

              int get() {
                static int C = 2; // Returned by the iterator
                return C;
              }
          )delim"_doc
      )

      .def(
          "to_decl",
          [](const dw::CompilationUnit& self, const DeclOpt* opt) {
            return opt ? self.to_decl(*opt) : self.to_decl();
          },
          "Generates a C/C++ definition for the functions defined in this "
          "compilation unit"_doc,
          "opt"_a.none() = nb::none()
      );
}

}
