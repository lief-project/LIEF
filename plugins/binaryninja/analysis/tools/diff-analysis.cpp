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
  if (argc < 4) {
    BN_ERR("Usage: {} <path>.bndb <original> <updated>", argv[0]);
    return 1;
  }

  std::string original_out = argv[2];
  std::string updated_out = argv[3];

  BN::InitPlugins();
  BN::Ref<BN::BinaryView> bv = BN::Load(argv[1], /*updateAnalysis=*/false);

  binaryninja::linear_export(*bv, original_out);

  if (!bv) {
    BN_ERR("Can't load: {}", argv[1]);
    return EXIT_FAILURE;
  }

  auto analyzer = analysis_plugin::Analyzer::from_bv(*bv);
  if (analyzer == nullptr) {
    return EXIT_FAILURE;
  }

  analyzer->run();

  binaryninja::linear_export(*bv, updated_out);

  bv->GetFile()->Close();
  BNShutdown();

  return EXIT_SUCCESS;
}
