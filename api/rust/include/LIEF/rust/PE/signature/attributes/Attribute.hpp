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
#pragma once
#include "LIEF/PE/signature/Attribute.hpp"
#include "LIEF/rust/Mirror.hpp"

class PE_Attribute : public Mirror<LIEF::PE::Attribute> {
  public:
  friend class PE_ContentType;
  friend class PE_GenericType;
  friend class PE_MsSpcNestedSignature;
  friend class PE_MsSpcStatementType;
  friend class PE_PKCS9AtSequenceNumber;
  friend class PE_PKCS9CounterSignature;
  friend class PE_PKCS9MessageDigest;
  friend class PE_PKCS9SigningTime;
  friend class PE_SpcSpOpusInfo;
  using lief_t = LIEF::PE::Attribute;
  using Mirror::Mirror;
};
