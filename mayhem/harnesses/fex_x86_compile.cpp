// SPDX-License-Identifier: MIT
// Fuzz FEX's guest-code compile path: x86 decoder (Frontend/X86Tables), OpcodeDispatcher, IR passes,
// register allocation and the Arm64 JIT emitter. The input is raw guest machine code mapped at
// 0x10000 (as CodeSizeValidation / TestHarnessRunner do) and compiled with CompileRIPCount; the
// generated code is never executed. FUZZ_GUEST_BITNESS (64 or 32) picks the guest mode at build time,
// because the mode is process-global config.
//
// State kept across inputs, on purpose: the Context, thread and code region (setup is expensive).
// Each input first invalidates every block compiled from the region and the region is fully
// rewritten, so no compiled code or guest bytes from an earlier input are reused.
#include "DummyHandlers.h"
#include "Common/HostFeatures.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/Thunks.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/Allocator.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/SignalScopeGuards.h>
#include <FEXCore/fextl/fmt.h>
#include <FEXCore/fextl/memory.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>

#ifndef FUZZ_GUEST_BITNESS
#define FUZZ_GUEST_BITNESS 64
#endif

namespace {
constexpr uint64_t CodeBase = 0x1'0000;
constexpr size_t CodeRegion = 64 * 1024;
constexpr size_t MaxCode = CodeRegion - 64; // keep a trailing HLT pad inside the region
constexpr uint64_t MaxInst = 500;

class FuzzSyscallHandler : public FEXCore::HLE::SyscallHandler, public FEXCore::Allocator::FEXAllocOperators {
public:
  void HandleSyscall(FEXCore::Core::CpuStateFrame* Frame) override {}
  std::optional<FEXCore::ExecutableFileSectionInfo>
  LookupExecutableFileSection(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestAddr) override {
    return std::nullopt;
  }
  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Address) override {
    return {0, UINT64_MAX, true};
  }
};

// FEX itself always installs a ThunkHandler (LinuxEmulation's, which answers "no such thunk" when no
// thunk libraries are configured); this one does the same.
class FuzzThunkHandler final : public FEXCore::ThunkHandler {
public:
  FEXCore::ThunkedFunction* LookupThunk(const FEXCore::IR::SHA256Sum& sha256) override {
    return nullptr;
  }
};

void MsgHandler(LogMan::DebugLevels Level, const char* Message) {}
void AssertHandler(const char* Message) {
  fprintf(stderr, "FEX assert: %s\n", Message);
  abort();
}

// Raw pointers, never freed: the process-lifetime objects are not torn down at exit (destroying the
// Context at exit runs vixl's Simulator destructor after its GCS stacks are gone, a use-after-free in
// the vixl test simulator, not in FEX).
FEXCore::Context::Context* CTX {};
FEXCore::SignalDelegator* SignalDelegation {};
FuzzSyscallHandler* SyscallHandler {};
FuzzThunkHandler ThunkHandler;
FEXCore::Core::InternalThreadState* Thread {};
FEXCore::Core::CPUState::gdt_segment gdt[32] {};
uint8_t* Code {};
} // namespace

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  LogMan::Throw::InstallHandler(AssertHandler);
  LogMan::Msg::InstallHandler(MsgHandler);
  FEXCore::Config::Initialize();
  FEXCore::Config::Load();
  FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, FUZZ_GUEST_BITNESS == 64 ? "1" : "0");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_MULTIBLOCK, "1");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_DISABLETELEMETRY, "1");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_TSOENABLED, "0");

  void* Mem = FEXCore::Allocator::mmap(reinterpret_cast<void*>(CodeBase), CodeRegion, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (reinterpret_cast<uint64_t>(Mem) != CodeBase) {
    fprintf(stderr, "could not map the guest code region at 0x%lx\n", (unsigned long)CodeBase);
    abort();
  }
  Code = static_cast<uint8_t*>(Mem);

  auto HostFeatures = FEX::FetchHostFeatures(FUZZ_GUEST_BITNESS == 64);
  CTX = FEXCore::Context::Context::CreateNewContext(HostFeatures).release();
  SignalDelegation = FEX::DummyHandlers::CreateSignalDelegator().release();
  SyscallHandler = fextl::make_unique<FuzzSyscallHandler>().release();
  CTX->SetSignalDelegator(SignalDelegation);
  CTX->SetSyscallHandler(SyscallHandler);
  CTX->SetThunkHandler(&ThunkHandler);
  if (!CTX->InitCore()) {
    fprintf(stderr, "InitCore failed\n");
    abort();
  }
  Thread = CTX->CreateThread();

  auto Frame = Thread->CurrentFrame;
  Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT] = &gdt[0];
  Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_LDT] = &gdt[0];
  Frame->State.cs_idx = FEXCore::Core::CPUState::DEFAULT_USER_CS << 3;
  auto GDT = FEXCore::Core::CPUState::GetSegmentFromIndex(Frame->State, Frame->State.cs_idx);
  FEXCore::Core::CPUState::SetGDTBase(GDT, 0);
  FEXCore::Core::CPUState::SetGDTLimit(GDT, 0xF'FFFFU);
  Frame->State.cs_cached = FEXCore::Core::CPUState::CalculateGDTBase(*GDT);
#if FUZZ_GUEST_BITNESS == 64
  GDT->L = 1;
  GDT->D = 0;
#else
  GDT->L = 0;
  GDT->D = 1;
#endif
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* Data, size_t Size) {
  if (Size == 0 || Size > MaxCode) {
    return -1;
  }
  {
    auto lk = FEXCore::GuardSignalDeferringSection(CTX->GetCodeInvalidationMutex(), Thread);
    CTX->InvalidateCodeBuffersCodeRange(CodeBase, CodeRegion);
    CTX->InvalidateThreadCachedCodeRange(Thread, CodeBase, CodeRegion);
  }
  memcpy(Code, Data, Size);
  memset(Code + Size, 0xF4, CodeRegion - Size); // HLT: ends any block that runs off the input
  CTX->CompileRIPCount(Thread, CodeBase, MaxInst);
  return 0;
}
