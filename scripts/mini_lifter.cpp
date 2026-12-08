// mini_lifter: raw x86-64 bytes + function table -> decoder-level LLVM IR module.
// Runs only RetDec's Decoder pass (no optimization passes), so the output is the
// faithful CPU-simulator form: registers as globals, every instruction modeled.
// Usage: mini_lifter <slice.bin> <vma-hex> <funclist> <out.ll>
//   funclist lines: <name> <start-hex> <end-hex>
// DF change (2026-12-06): env MINI_LIFTER_SELECTED=1 restricts the decoder to the listed function ranges
// (RetDec selectedRanges + selectedDecodeOnly), so a sparse function set can be lifted out of the whole segment.
#include <cstdint>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <execinfo.h>
#include <signal.h>
#include <unistd.h>
#include <cstdlib>

#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/Support/raw_ostream.h>

#include "retdec/config/config.h"
#include "retdec/bin2llvmir/providers/config.h"
#include "retdec/bin2llvmir/providers/abi/abi.h"
#include "retdec/bin2llvmir/providers/fileimage.h"
#include "retdec/fileformat/file_format/raw_data/raw_data_format.h"
#include "retdec/bin2llvmir/providers/names.h"
#include "retdec/bin2llvmir/providers/demangler.h"
#include "retdec/bin2llvmir/providers/debugformat.h"
#include "retdec/loader/image_factory.h"
#include "retdec/bin2llvmir/optimizations/decoder/decoder.h"
#include "retdec/bin2llvmir/analyses/symbolic_tree.h"


static void segv_handler(int) {
    void* bt[32];
    int n = backtrace(bt, 32);
    backtrace_symbols_fd(bt, n, STDERR_FILENO);
    _exit(139);
}

int main(int argc, char** argv)
{
    if (argc != 5) {
        std::cerr << "usage: mini_lifter slice.bin vma-hex funclist out.ll\n";
        return 1;
    }
    signal(SIGSEGV, segv_handler);
    std::string slice = argv[1];
    uint64_t vma = std::stoull(argv[2], nullptr, 0);
    std::string funclist = argv[3];
    std::string out = argv[4];

    retdec::config::Config cfg;
    cfg.parameters.setInputFile(slice);
    cfg.parameters.setSectionVMA(vma);
    cfg.parameters.setEntryPoint(vma);
    cfg.architecture.setName("x86");
    cfg.architecture.setBitSize(64);
    cfg.architecture.setIsEndianLittle();

    const char* sel_env = getenv("MINI_LIFTER_SELECTED");
    bool selected = sel_env && sel_env[0] == '1';
    std::ifstream fs(funclist);
    std::string line;
    uint64_t s, e;
    std::string name;
    while (std::getline(fs, line)) {
        std::istringstream ss(line);
        if (!(ss >> name >> std::hex >> s >> e)) continue;
        retdec::common::Function f(s, e, name);
        f.setIsUserDefined();
        cfg.functions.insert(f);
        if (selected) cfg.parameters.selectedRanges.insert(retdec::common::AddressRange(s, e));
    }
    if (selected) cfg.parameters.setIsSelectedDecodeOnly(true);
    std::cerr << "functions: " << cfg.functions.size() << "\n";

    llvm::LLVMContext ctx;
    llvm::Module mod("mini", ctx);

    auto* bcfg = retdec::bin2llvmir::ConfigProvider::addConfig(&mod, cfg);
    auto* abi = retdec::bin2llvmir::AbiProvider::addAbi(&mod, bcfg);
    std::cerr << "STEP 1: addAbi done, abi=" << (void*)abi << "\n";
    auto fmt = std::make_shared<retdec::fileformat::RawDataFormat>(slice);
    std::cerr << "STEP 2: RawDataFormat>(slice) done\n";
    fmt->setTargetArchitecture(retdec::fileformat::Architecture::X86_64);
    fmt->setEndianness(retdec::utils::Endianness::LITTLE);
    fmt->setBytesPerWord(1);
    fmt->setBaseAddress(retdec::common::Address(vma));
    auto* img = retdec::bin2llvmir::FileImageProvider::addFileImage(&mod, fmt, bcfg);
    std::cerr << "STEP 3: addFileImage done\n";
    auto* dm = retdec::bin2llvmir::DemanglerProvider::addDemangler(&mod, bcfg, nullptr);
    std::cerr << "STEP 4: addDemangler done\n";
    auto limg = retdec::loader::createImage(fmt);
    auto* dbg = retdec::bin2llvmir::DebugFormatProvider::addDebugFormat(&mod, limg.get(), "", dm);
    std::cerr << "STEP 5: addDebugFormat done\n";
    retdec::bin2llvmir::NameContainer names(&mod, bcfg, dbg, img, dm);
    std::cerr << "STEP 6: NameContainer names done\n";

    retdec::bin2llvmir::SymbolicTree::setAbi(abi);
    retdec::bin2llvmir::Decoder dec;
    bool ok = dec.runOnModuleCustom(mod, bcfg, img, dbg, &names, abi);
    std::cerr << "STEP 7: runOnModuleCustom done\n";
    std::cerr << "decoder: " << (ok ? "changed" : "unchanged")
              << ", functions in module: " << mod.size() << "\n";

    std::error_code ec;
    llvm::raw_fd_ostream os(out, ec);
    if (ec) { std::cerr << "open out: " << ec.message() << "\n"; return 1; }
    mod.print(os, nullptr);
    return 0;
}
