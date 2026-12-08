// SPDX-License-Identifier: MIT
// Fuzz FEX::VolatileMetadata::ParseExtendedVolatileMetadata, the parser for the
// ExtendedVolatileMetadata config option (a user/app-config string of per-module descriptor lists).
#include "Common/VolatileMetadata.h"

#include <cstdint>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* Data, size_t Size) {
  auto Result = FEX::VolatileMetadata::ParseExtendedVolatileMetadata(std::string_view(reinterpret_cast<const char*>(Data), Size));
  size_t Total = 0;
  for (auto& [Name, Meta] : Result) {
    Total += Name.size();
  }
  (void)Total;
  return 0;
}
