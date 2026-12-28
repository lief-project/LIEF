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
#include "DyldSharedCache/pyDyldSharedCache.hpp"
#include "LIEF/DyldSharedCache/DyldSharedCache.hpp"

#include "typing/StrOrPath.hpp"
#include <nanobind/make_iterator.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/unique_ptr.h>
#include <nanobind/stl/vector.h>

#include "nanobind/extra/random_access_iterator.hpp"
#include "nanobind/utils.hpp"

#include "pyErr.hpp"

#include "pyOwningIterator.hpp"

namespace LIEF::dsc::py {
template<>
void create<dsc::DyldSharedCache>(nb::module_& m) {
  nb::class_<dsc::DyldSharedCache> cache(
      m, "DyldSharedCache", "This class represents a dyld shared cache file."_doc
  );

  nb::enum_<dsc::DyldSharedCache::VERSION>(cache, "VERSION")
      .value("UNKNOWN", dsc::DyldSharedCache::VERSION::UNKNOWN)
      .value("DYLD_95_3", dsc::DyldSharedCache::VERSION::DYLD_95_3,
             "dyld-95.3 (2007-10-30)"_doc)
      .value("DYLD_195_5", dsc::DyldSharedCache::VERSION::DYLD_195_5,
             "dyld-195.5 (2011-07-13)"_doc)
      .value("DYLD_239_3", dsc::DyldSharedCache::VERSION::DYLD_239_3,
             "dyld-239.3 (2013-10-29)"_doc)
      .value("DYLD_360_14", dsc::DyldSharedCache::VERSION::DYLD_360_14,
             "dyld-360.14 (2015-09-04)"_doc)
      .value("DYLD_421_1", dsc::DyldSharedCache::VERSION::DYLD_421_1,
             "dyld-421.1 (2016-09-22)"_doc)
      .value("DYLD_832_7_1", dsc::DyldSharedCache::VERSION::DYLD_832_7_1,
             "dyld-832.7.1 (2020-11-19)"_doc)
      .value("DYLD_940", dsc::DyldSharedCache::VERSION::DYLD_940,
             "dyld-940 (2021-02-09)"_doc)
      .value("DYLD_1042_1", dsc::DyldSharedCache::VERSION::DYLD_1042_1,
             "dyld-1042.1 (2022-10-19)"_doc)
      .value("DYLD_1231_3", dsc::DyldSharedCache::VERSION::DYLD_1231_3,
             "dyld-1231.3 (2024-09-24)"_doc)
      .value("DYLD_1284_13", dsc::DyldSharedCache::VERSION::DYLD_1284_13,
             "dyld-1284.4 (2025-04-25)"_doc)
      .value("UNRELEASED", dsc::DyldSharedCache::VERSION::UNRELEASED,
             R"doc(
             This value is used for versions of dyld not publicly released or
             not yet supported by LIEF.
             )doc"_doc);


  nb::enum_<dsc::DyldSharedCache::DYLD_TARGET_PLATFORM>(
      cache, "PLATFORM", "Platforms supported by the dyld shared cache"_doc
  )
      .value("UNKNOWN", dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::UNKNOWN)
      .value("MACOS", dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::MACOS)
      .value("IOS", dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::IOS)
      .value("TVOS", dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::TVOS)
      .value("WATCHOS", dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::WATCHOS)
      .value("BRIDGEOS", dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::BRIDGEOS)
      .value("IOSMAC", dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::IOSMAC)
      .value("IOS_SIMULATOR",
             dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::IOS_SIMULATOR)
      .value("TVOS_SIMULATOR",
             dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::TVOS_SIMULATOR)
      .value("WATCHOS_SIMULATOR",
             dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::WATCHOS_SIMULATOR)
      .value("DRIVERKIT", dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::DRIVERKIT)
      .value("VISIONOS", dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::VISIONOS)
      .value("VISIONOS_SIMULATOR",
             dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::VISIONOS_SIMULATOR)
      .value("FIRMWARE", dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::FIRMWARE)
      .value("SEPOS", dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::SEPOS)
      .value("ANY", dsc::DyldSharedCache::DYLD_TARGET_PLATFORM::ANY);

  nb::enum_<dsc::DyldSharedCache::DYLD_TARGET_ARCH>(
      cache, "ARCH", "Architecture supported by the dyld shared cache"_doc
  )
      .value("UNKNOWN", dsc::DyldSharedCache::DYLD_TARGET_ARCH::UNKNOWN)
      .value("I386", dsc::DyldSharedCache::DYLD_TARGET_ARCH::I386)
      .value("X86_64", dsc::DyldSharedCache::DYLD_TARGET_ARCH::X86_64)
      .value("X86_64H", dsc::DyldSharedCache::DYLD_TARGET_ARCH::X86_64H)
      .value("ARMV5", dsc::DyldSharedCache::DYLD_TARGET_ARCH::ARMV5)
      .value("ARMV6", dsc::DyldSharedCache::DYLD_TARGET_ARCH::ARMV6)
      .value("ARMV7", dsc::DyldSharedCache::DYLD_TARGET_ARCH::ARMV7)
      .value("ARM64", dsc::DyldSharedCache::DYLD_TARGET_ARCH::ARM64)
      .value("ARM64E", dsc::DyldSharedCache::DYLD_TARGET_ARCH::ARM64E);

  cache
      .def_static("from_path", &dsc::DyldSharedCache::from_path,
                  "See: :meth:`lief.dsc.load` for the details"_doc, "path"_a,
                  "arch"_a = "")
      .def_static("from_files", &dsc::DyldSharedCache::from_files,
                  "See: :meth:`lief.dsc.load` for the details"_doc, "files"_a)
      .def_prop_ro("filename", &dsc::DyldSharedCache::filename,
                   R"doc(
                   Filename of the dyld shared file associated with this object.

                   For instance: ``dyld_shared_cache_arm64e, dyld_shared_cache_arm64e.62.dyldlinkedit``
                   )doc"_doc)
      .def_prop_ro("version", &dsc::DyldSharedCache::version,
                   "Version of dyld used by this cache"_doc)
      .def_prop_ro(
          "filepath", &dsc::DyldSharedCache::filepath,
          R"doc(
          Full path to the original dyld shared cache file associated with object
          (e.g. ``/cache/visionos/dyld_shared_cache_arm64e.42``)
          )doc"_doc
      )
      .def_prop_ro("load_address", &dsc::DyldSharedCache::load_address,
                   "Base address of this cache"_doc)
      .def_prop_ro(
          "arch_name", &dsc::DyldSharedCache::arch_name,
          "Name of the architecture targeted by this cache (``x86_64h``)"_doc
      )
      .def_prop_ro("platform", &dsc::DyldSharedCache::platform,
                   "Platform targeted by this cache (e.g. vision-os)"_doc)
      .def_prop_ro("arch", &dsc::DyldSharedCache::arch,
                   "Architecture targeted by this cache"_doc)
      .def_prop_ro("has_subcaches", &dsc::DyldSharedCache::has_subcaches,
                   "True if the subcaches are associated with this cache"_doc)
      .def("find_lib_from_va", &dsc::DyldSharedCache::find_lib_from_va,
           R"doc(
           Find the :class:`lief.dsc.Dylib` that encompasses the given virtual address.
           It returns ``None`` if a Dylib can't be found.
           )doc",
           "virtual_address"_a, nb::keep_alive<0, 1>())
      .def("find_lib_from_path", &dsc::DyldSharedCache::find_lib_from_path,
           "Find the Dylib whose :attr:`lief.dsc.Dylib.path` matches the provided "
           "path.",
           "path"_a, nb::keep_alive<0, 1>())
      .def("find_lib_from_name", &dsc::DyldSharedCache::find_lib_from_name,
           R"doc(
           Find the Dylib whose filename of :attr:`lief.dsc.Dylib.path` matches the
           provided name.

           If multiple libraries have the same name (but with a different path),
           the **first one** matching the provided name is returned.
           )doc",
           "name"_a, nb::keep_alive<0, 1>())
      .def_prop_ro(
          "libraries",
          [](const DyldSharedCache& self) {
            auto libraries =
                LIEF::py::owning_random_access_range(self.libraries());
            return nb::make_random_access_iterator(
                nb::type<DyldSharedCache>(), "dylib_iterator", libraries.begin(),
                libraries.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          R"doc(
          Return a list-like of the :class:`~.Dylib` embedded in this dyld shared cache
          )doc"_doc
      )

      .def_prop_ro(
          "mapping_info",
          [](const DyldSharedCache& self) {
            auto mapping =
                LIEF::py::owning_random_access_range(self.mapping_info());
            return nb::make_random_access_iterator(nb::type<DyldSharedCache>(),
                                                   "mapping_info_iterator",
                                                   mapping.begin(), mapping.end(),
                                                   nb::keep_alive<0, 1>());
          },
          nb::keep_alive<0, 1>(),
          R"doc(
          Return a list-like of the :class:`~.MappingInfo` embedded in this dyld shared cache
          )doc"_doc
      )

      .def_prop_ro(
          "subcaches",
          [](const DyldSharedCache& self) {
            auto subcaches =
                LIEF::py::owning_random_access_range(self.subcaches());
            return nb::make_random_access_iterator(
                nb::type<DyldSharedCache>(), "subcache_iterator",
                subcaches.begin(), subcaches.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          R"doc(
          Return a list-like of :class:`~.SubCache` embedded in this (main)
          dyld shared cache
          )doc"_doc
      )

      .def(
          "get_content_from_va",
          [](const DyldSharedCache& self, uint64_t addr, size_t size) {
            return nb::to_bytes(self.get_content_from_va(addr, size));
          },
          "Return the content at the specified virtual address"_doc, "addr"_a,
          "size"_a
      )

      .def("cache_for_address", &DyldSharedCache::cache_for_address,
           "Find the sub-DyldSharedCache that wraps the given virtual address"_doc,
           "address"_a, nb::keep_alive<0, 1>())

      .def_prop_ro(
          "main_cache", &DyldSharedCache::main_cache,
          R"doc(
          Return the principal dyld shared cache in the case of multiple subcaches
          )doc"_doc,
          nb::keep_alive<0, 1>()
      )

      .def("find_subcache", &DyldSharedCache::find_subcache,
           R"doc(
           Try to find the DyldSharedCache associated with the filename given
           in the first parameter.
           )doc"_doc,
           "filename"_a, nb::keep_alive<0, 1>())

      .def(
          "va_to_offset",
          [](DyldSharedCache& self, uint64_t va) {
            return LIEF::py::error_or(&DyldSharedCache::va_to_offset, self, va);
          },
          R"doc(
          Convert the given virtual address into an offset.

          .. warning::

              If the shared cache contains multiple subcaches,
              this function needs to be called on the targeted subcache.
              See :func:`~.DyldSharedCache.cache_for_address` to find the
              associated subcache.
          )doc"_doc,
          "virtual_address"_a
      )

      .def(
          "disassemble",
          [](const DyldSharedCache& self, uint64_t addr) {
            auto insts = LIEF::py::owning_range(self.disassemble(addr));
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<DyldSharedCache>(), "instructions_iterator",
                insts.begin(), insts.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          R"doc(
          Disassemble instructions at the provided virtual address.

          This function returns an iterator over :class:`lief.assembly.Instruction`.
          )doc"_doc
      )

      .def("enable_caching", &DyldSharedCache::enable_caching,
           R"doc(
           When enabled, this function allows to record and to keep in *cache*,
           dyld shared cache information that are costly to access.

           For instance, GOT symbols, rebases information, stub symbols, ...

           It is **highly** recommended to enable this function when processing
           a dyld shared cache several times or when extracting a large number of
           :class:`lief.dsc.Dylib` with enhanced extraction options
           (e.g. :attr:`lief.dsc.Dylib.extract_opt_t.fix_branches`)

           One can enable caching by calling this function:

           .. code-block:: python

             dyld_cache = lief.dsc.load("macos-15.0.1/");
             dyld_cache.enable_caching("~/.cache/lief-dsc");

           One can also enable this cache optimization **globally** using the
           function: :func:`lief.dsc.enable_cache` or by setting the environment variable
           ``DYLDSC_ENABLE_CACHE`` to 1.
           )doc"_doc,
           "target_dir"_a)

      .def("flush_cache", &DyldSharedCache::flush_cache,
           R"doc(
           Flush internal information into the on-disk cache (see: :meth:`~.enable_caching`)
           )doc"_doc);

  m.def("load", nb::overload_cast<const std::vector<std::string>&>(&dsc::load),
        R"doc(
        Load a shared cache from a list of files.

        .. code-block:: python

          files = [
            "/tmp/dsc/dyld_shared_cache_arm64e",
            "/tmp/dsc/dyld_shared_cache_arm64e.1"
          ]
          cache = lief.dsc.load(files)
        )doc"_doc,
        "files"_a);

  m.def(
      "load",
      [](LIEF::py::typing::StrOrPath path, const std::string& arch) {
        return load(path.to_string(), arch);
      },
      R"doc(
      Load a shared cache from a single file or from a directory specified
      by the ``path`` parameter.

      In the case where multiple architectures are
      available in the ``path`` directory, the ``arch`` parameter can be used to
      define which architecture should be preferred.

      **Example:**

      .. code-block:: python

        # From a directory (split caches)
        cache = lief.dsc.load("vision-pro-2.0/")

        # From a single cache file
        cache = lief.dsc.load("ios-14.2/dyld_shared_cache_arm64")

        # From a directory with multiple architectures
        cache = lief.dsc.load("macos-12.6/", "x86_64h")
      )doc"_doc,
      "path"_a, "arch"_a = ""
  );
}
}
