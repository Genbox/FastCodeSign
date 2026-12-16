namespace Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;

// https://github.com/apple-oss-distributions/cctools/blob/483f452caad0ebe3fbe198d3f8c2b1bea848df6c/include/mach-o/loader.h
internal enum MachFileType : uint
{
    Object = 0x1, // relocatable object file
    Execute = 0x2, // demand paged executable file
    FvmLib = 0x3, // fixed VM shared library file
    Core = 0x4, // core file
    Preload = 0x5, // preloaded executable file
    Dylib = 0x6, // dynamically bound shared library
    Dylinker = 0x7, // dynamic link editor
    Bundle = 0x8, // dynamically bound bundle file
    DylibStub = 0x9, // shared library stub for static linking only, no section contents
    Dsym = 0xa, // companion file with only debug sections
    KextBundle = 0xb, // x86_64 kexts
    FileSet = 0xc // set of mach-o's
}
