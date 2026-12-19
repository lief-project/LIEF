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
#include "LIEF/PE/signature/PKCS9TSTInfo.hpp"
#include "LIEF/PE/EnumToString.hpp"

#include "internal_utils.hpp"

#include <spdlog/fmt/fmt.h>


namespace LIEF::PE {

void PKCS9TSTInfo::accept(Visitor& visitor) const {
  visitor.visit(*this);
}

void PKCS9TSTInfo::print(std::ostream& os) const {
  const x509::date_t& time = generation_time();
  os << fmt::format("Version:         {}\n", version())
     << fmt::format("Message Imprint: {} - {}\n", to_string(imprint_algorithm()),
                    hex_dump(message_imprint()))
     << fmt::format(
            "Generation Time: {:d}/{:02d}/{:02d} - {:02d}:{:02d}:{:02d}{}\n",
            time[0], time[1], time[2], time[3], time[4], time[5],
            has_fractional_seconds() ? " (+ fraction of second)" : ""
        );
}

}
