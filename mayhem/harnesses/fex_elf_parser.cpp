// SPDX-License-Identifier: MIT
// Fuzz FEX's guest ELF parser (ELFParser / ELFContainer), the code that reads the program and
// interpreter headers of every ELF `FEX <elf>` loads, plus the queries FEX runs on it afterwards
// (section headers, build-id note, text relocations, raw/classified relocations for the code cache).
// The input is written to an in-memory memfd so the parser reads it through its real fd interface.
#include "Linux/Utils/ELFParser.h"
#include "Linux/Utils/ELFContainer.h"

#include <cstdint>
#include <cstdio>
#include <sys/mman.h>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* Data, size_t Size) {
  int fd = memfd_create("fex_elf_fuzz", MFD_CLOEXEC);
  if (fd < 0) {
    return 0;
  }
  size_t Off = 0;
  while (Off < Size) {
    ssize_t W = write(fd, Data + Off, Size - Off);
    if (W <= 0) {
      close(fd);
      return 0;
    }
    Off += W;
  }
  lseek(fd, 0, SEEK_SET);

  int fd2 = dup(fd);
  (void)::ELFLoader::ELFContainer::GetELFType(fd2);
  if (fd2 >= 0) {
    close(fd2);
  }

  ELFParser Parser;
  // ReadElf takes ownership of the fd (Closefd in the destructor / on the next ReadElf).
  if (Parser.ReadElf(fd)) {
    // Same queries, in the same order, as FEX's SMC tracking (SyscallsSMCTracking.cpp) and the
    // offline compiler (FEXOfflineCompiler/Main.cpp) run on a loaded guest ELF.
    (void)Parser.PopulateRelocations();
    (void)Parser.HasCodeRelocations();
    (void)Parser.GetBuildID();
    if (Parser.type == ::ELFLoader::ELFContainer::TYPE_X86_32) {
      (void)Parser.ReadRawRelocations32();
    }
  }
  return 0;
}
