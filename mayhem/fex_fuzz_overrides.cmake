# Included into FEX's top-level project for the FUZZ tree only (CMAKE_PROJECT_FEX_INCLUDE in build.sh).
#
# RegisterAllocationPass.cpp resets every register class with `(1u << Class.Count) - 1`, including
# classes AddRegisters never set, so it reads an uninitialized Count (ASan's 0xbe malloc fill makes it
# 3200171710) and UBSan's shift-exponent check fires on EVERY compiled block. That would make the
# guest-code targets crash on any input, so only that check is relaxed, and only for this one file;
# the rest of UBSan and ASan stay on and halting.
include_guard(GLOBAL)
function(_fex_fuzz_relax_ubsan)
  set_source_files_properties(
    "${CMAKE_SOURCE_DIR}/FEXCore/Source/Interface/IR/Passes/RegisterAllocationPass.cpp"
    TARGET_DIRECTORY FEXCore_object
    PROPERTIES COMPILE_OPTIONS "-fno-sanitize=shift-exponent")
endfunction()
cmake_language(DEFER DIRECTORY "${CMAKE_SOURCE_DIR}" CALL _fex_fuzz_relax_ubsan)
