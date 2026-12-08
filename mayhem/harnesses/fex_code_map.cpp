// SPDX-License-Identifier: MIT
// Fuzz FEX's code-map reader, FEXCore::CodeMap::ParseCodeMap (FEXCore/Source/Interface/Core/CodeCache.cpp):
// the binary record stream FEX writes while running a program and that FEXOfflineCompiler reads back
// to generate code caches. The input is the file's content; it is written to a temp file and parsed
// through a std::ifstream, as FEXOfflineCompiler does.
//
// Precondition (CodeCache.cpp ParseCodeMap): a block entry whose file id is the reserved value
// 0xffff'ffff'ffff'ffff, while no file was registered under that id, is fatal by design
// (ERROR_AND_DIE_FMT "Malformed code map"). Such inputs are rejected (-1) by a pre-scan that walks the
// records exactly as ParseCodeMap does; every other input reaches the parser.
//
// State kept across inputs: none; the temp file is created and removed per input.
#include <FEXCore/Core/CodeCache.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/fextl/set.h>
#include <FEXCore/fextl/string.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <unistd.h>

namespace {
void MsgHandler(LogMan::DebugLevels Level, const char* Message) {}
void AssertHandler(const char* Message) {
  fprintf(stderr, "FEX assert: %s\n", Message);
  abort();
}

constexpr uint64_t Reserved = 0xffff'ffff'ffff'ffffULL;

// Mirrors ParseCodeMap's record walk; returns true if it would reach ERROR_AND_DIE_FMT.
bool HitsMalformedAbort(const uint8_t* Data, size_t Size) {
  fextl::set<uint64_t> Known;
  size_t Pos = 0;
  auto ReadU64 = [&](uint64_t& V) {
    if (Size - Pos < 8) {
      return false;
    }
    memcpy(&V, Data + Pos, 8);
    Pos += 8;
    return true;
  };
  while (true) {
    if (Size - Pos < 12) {
      return false;
    }
    uint64_t FileId;
    uint32_t BlockOffset;
    memcpy(&FileId, Data + Pos, 8);
    memcpy(&BlockOffset, Data + Pos + 8, 4);
    Pos += 12;
    if (FileId == Reserved && BlockOffset == 0xffff'ffffU) {
      uint64_t Ext;
      if (!ReadU64(Ext)) {
        return false;
      }
      const void* Nul = memchr(Data + Pos, '\0', Size - Pos);
      if (!Nul) {
        return false; // getline hits EOF, the padding read fails, the parser stops
      }
      size_t Len = static_cast<const uint8_t*>(Nul) - (Data + Pos);
      Pos += Len + 1;
      size_t Pad = ((Len + 1 + 3) & ~size_t {3}) - Len - 1;
      if (Size - Pos < Pad) {
        return false;
      }
      Pos += Pad;
      Known.insert(Ext);
    } else if (FileId == Reserved && (BlockOffset == 0xffff'ffeeU || BlockOffset == 0xffff'ffefU)) {
      uint64_t Exe;
      if (!ReadU64(Exe)) {
        return false;
      }
      Known.insert(Exe);
    } else if (!Known.contains(FileId) && FileId == Reserved) {
      return true;
    }
  }
}
} // namespace

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  LogMan::Throw::InstallHandler(AssertHandler);
  LogMan::Msg::InstallHandler(MsgHandler);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* Data, size_t Size) {
  if (HitsMalformedAbort(Data, Size)) {
    return -1;
  }
  const char* TmpDir = getenv("TMPDIR");
  fextl::string Path = fextl::string(TmpDir && *TmpDir ? TmpDir : "/tmp") + "/fex_codemap_fuzz_XXXXXX";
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
    std::ifstream File(Path.c_str(), std::ios::binary);
    auto Parsed = FEXCore::CodeMap::ParseCodeMap(File);
    size_t Total = 0;
    for (const auto& [Id, Contents] : Parsed) {
      Total += Contents.Blocks.size() + Contents.Filename.size() + Contents.ExecutableBitness.value_or(0);
    }
    volatile size_t Sink = Total;
    (void)Sink;
  }
  unlink(Path.c_str());
  return 0;
}
