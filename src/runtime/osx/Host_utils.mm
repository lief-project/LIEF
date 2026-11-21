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
#import <Foundation/Foundation.h>
#include <string>

#include <dlfcn.h>

#include "LIEF/runtime/osx/Host.hpp"
#include "runtime/osx/utils.h"
#include "logging.hpp"

namespace LIEF::runtime::osx {

bool Host::is_sip_enabled() {
  using fn_t = int (*)(uint32_t*);
  static fn_t csr_get_active_config = [] {
    auto F = reinterpret_cast<fn_t>(
        dlsym(RTLD_DEFAULT, "csr_get_active_config"));
    if (F == nullptr) {
      LIEF_ERR("dlsym err: {} ({})", dlerror(), Host::os_version_name());
    }
    return F;
  }();

  if (csr_get_active_config == nullptr) {
    return true; // unable to resolve: assume SIP is enabled
  }

  uint32_t config = 0;
  if (csr_get_active_config(&config) != 0) {
    return true; // unable to determine: assume SIP is enabled
  }
  return config == 0;
}

std::string Host::os_version_name() {
  return NSStringToUTF8(NSProcessInfo.processInfo.operatingSystemVersionString);
}

Host::version_t Host::os_version() {
  NSOperatingSystemVersion ver = NSProcessInfo.processInfo.operatingSystemVersion;
  return {
    static_cast<uint32_t>(ver.majorVersion),
    static_cast<uint32_t>(ver.minorVersion),
    static_cast<uint32_t>(ver.patchVersion)
  };
}
}
