// SPDX-License-Identifier: MIT
// Fuzz FEX's JSON config loader (Source/Common/Config.cpp MainLoader::Load -> JSONPool/tiny-json ->
// the "Config" and "AppOverrides" walkers -> OptionMapper::MapNameToOption): the code that reads
// ~/.fex-emu/Config.json and the FEX_APP_CONFIG override file. The input is the file's content; it is
// written to a temp file and loaded as a user-override layer for application "fuzz".
//
// Precondition (Config.cpp LoadJSonConfig): text that FEX::JSON::CreateJSON cannot parse is fatal by
// design (ERROR_AND_DIE_FMT "invalid JSON format"), so such inputs are rejected (-1) using the same
// parser before the loader runs.
//
// State kept across inputs: none; the temp file and the layer are created and destroyed per input.
#include "Common/Config.h"
#include "Common/JSONPool.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/fextl/string.h>
#include <FEXCore/fextl/vector.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <unistd.h>

namespace {
void MsgHandler(LogMan::DebugLevels Level, const char* Message) {}
void AssertHandler(const char* Message) {
  fprintf(stderr, "FEX assert: %s\n", Message);
  abort();
}
} // namespace

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  LogMan::Throw::InstallHandler(AssertHandler);
  LogMan::Msg::InstallHandler(MsgHandler);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* Data, size_t Size) {
  {
    fextl::vector<char> Copy(Data, Data + Size);
    Copy.push_back('\0');
    FEX::JSON::JsonAllocator Pool {};
    if (!FEX::JSON::CreateJSON(Copy, Pool)) {
      return -1;
    }
  }

  const char* TmpDir = getenv("TMPDIR");
  fextl::string Path = fextl::string(TmpDir && *TmpDir ? TmpDir : "/tmp") + "/fex_config_fuzz_XXXXXX";
  int fd = mkstemp(Path.data());
  if (fd < 0) {
    return 0;
  }
  size_t Off = 0;
  while (Off < Size) {
    ssize_t W = write(fd, Data + Off, Size - Off);
    if (W <= 0) {
      break;
    }
    Off += W;
  }
  close(fd);

  {
    auto Layer = FEX::Config::CreateUserOverrideLayer(Path, fextl::string("fuzz"));
    Layer->Load();
  }
  unlink(Path.c_str());
  return 0;
}
