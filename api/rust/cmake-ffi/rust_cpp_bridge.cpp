/* Copyright 2025 - 2026 R. Thomas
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
#include "asm/config.hpp"

#include "LIEF/rust/asm/AssemblerConfig.hpp"

#include <string_view>
#include <memory>

class RustAssemblerConfig : public LIEF::assembly::AssemblerConfig {
  public:
  RustAssemblerConfig(const AssemblerConfig_r& impl) :
    LIEF::assembly::AssemblerConfig(),
    impl_(const_cast<AssemblerConfig_r*>(&impl)) {}

  std::optional<uint64_t> resolve_symbol(std::string_view name) override {
    int64_t addr = impl_->resolve_symbol(rust::Str(name.data(), name.size()));
    if (addr < 0) {
      return std::nullopt;
    }
    return addr;
  }

  ~RustAssemblerConfig() override = default;

  protected:
  AssemblerConfig_r* impl_ = nullptr;
};

std::unique_ptr<LIEF::assembly::AssemblerConfig>
    from_rust(const AssemblerConfig_r& config) {
  return std::make_unique<RustAssemblerConfig>(config);
}
