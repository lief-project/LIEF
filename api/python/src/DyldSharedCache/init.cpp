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
#include "DyldSharedCache/init.hpp"
#include "DyldSharedCache/pyDyldSharedCache.hpp"
#include "LIEF/DyldSharedCache/caching.hpp"

#include "typing/StrOrPath.hpp"
#include <nanobind/stl/string.h>
#include <nanobind/stl/unique_ptr.h>

namespace LIEF::dsc {
class DyldSharedCache;
class Dylib;
class SubCache;
class MappingInfo;
}

namespace LIEF::dsc::py {
void init(nb::module_& m) {
  nb::module_ mod = m.def_submodule("dsc");
  init_utils(m);

  mod.def(
      "enable_cache", nb::overload_cast<>(&enable_cache),
      R"doc(
      Enable globally cache/memoization. One can also leverage this function
      by setting the environment variable ``DYLDSC_ENABLE_CACHE`` to ``1``

      By default, LIEF will use the directory specified by the environment
      variable ``DYLDSC_CACHE_DIR`` as its cache-root directory:

      .. code-block:: console

        DYLDSC_ENABLE_CACHE=1 DYLDSC_CACHE_DIR=/tmp/my_dir python ./my-script.py

      Otherwise, if ``DYLDSC_CACHE_DIR`` is not set, LIEF will use the following
      directory (in this priority):

      1. System or user cache directory

        - macOS: ``DARWIN_USER_TEMP_DIR`` / ``DARWIN_USER_CACHE_DIR`` + ``/dyld_shared_cache``
        - Linux: ``${XDG_CACHE_HOME}/dyld_shared_cache``
        - Windows: ``%LOCALAPPDATA%\dyld_shared_cache``

      2. Home directory

        - macOS/Linux: ``$HOME/.dyld_shared_cache``
        - Windows: ``%USERPROFILE%\.dyld_shared_cache``

      See :meth:`lief.dsc.DyldSharedCache.enable_caching` for a finer granularity
      )doc"_doc
  );

  mod.def(
      "enable_cache",
      [](LIEF::py::typing::StrOrPath path) {
        return enable_cache(path.to_string());
      },
      R"doc(
      Same behavior as the other :meth:`~.enable_cache` function but using a
      user-provided cache directory instead of an inferred one.
      )doc"_doc,
      "target_cache_dir"_a
  );

  create<LIEF::dsc::DyldSharedCache>(mod);
  create<LIEF::dsc::Dylib>(mod);
  create<LIEF::dsc::SubCache>(mod);
  create<LIEF::dsc::MappingInfo>(mod);
}
}
