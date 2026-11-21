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
#include "log.hpp"

#include "binaryninja/lief_utils.hpp"
#include <binaryninja/binaryninjaapi.h>
#include <binaryninja/binaryninjacore.h>

#include "binaryninja/analysis/Analyzer.hpp"

namespace BN = BinaryNinja;

using namespace analysis_plugin;

int main(int argc, const char** argv) {
  if (argc < 3) {
    BN_ERR("Usage: {} <target> <output>", argv[0]);
    return 1;
  }

  std::string target = argv[1];
  std::string output = argv[2];

  BN::InitPlugins();
  BN::Ref<BN::BinaryView> bv = BN::Load(target, /*updateAnalysis=*/true);

  if (!bv) {
    BN_ERR("Can't load: {}", argv[1]);
    return EXIT_FAILURE;
  }

  bv->CreateDatabase(output);
  bv->GetFile()->Close();

  BNShutdown();

  return EXIT_SUCCESS;
}
