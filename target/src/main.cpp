// =====================================================================
//  vmprotect-integrity-toctou  --  TARGET
// ---------------------------------------------------------------------
//  Minimal target for the TOCTOU PoC against integrity checks.
//
//  It contains exactly ONE gate check with a condition that is always
//  FALSE in the original (g_patched == 0). The "protected" path
//  ("ACCESS GRANTED") is therefore never reached -- unless someone
//  patches the conditional jump inside the window between check and
//  use.
//
//  To make testing easier, the target reports the location of the check
//  itself:
//      * module base (ASLR)
//      * RVA of the check
//      * absolute runtime address
//      * hexdump of the check bytes, conditional jump highlighted
//
//  Windows / x64 only. Build: see target/build.bat.
// =====================================================================

#include <cstdint>
#include <cstdio>
#include <windows.h>

// ------------------------------------------------------------------ //
//  ANSI colors (VT100). Enabled on the Windows console below.
// ------------------------------------------------------------------ //
#define C_RST  "\x1b[0m"
#define C_DIM  "\x1b[2m"
#define C_RED  "\x1b[91m"
#define C_GRN  "\x1b[92m"
#define C_YEL  "\x1b[93m"
#define C_BLU  "\x1b[94m"
#define C_MAG  "\x1b[95m"
#define C_CYN  "\x1b[96m"
#define C_WHT  "\x1b[97m"
#define C_BGRED "\x1b[41;97m"

static void enable_vt() {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (GetConsoleMode(h, &mode))
        SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
}

// ------------------------------------------------------------------ //
//  The gate flag. volatile so the compiler does not optimize the check
//  away (otherwise there is no conditional jump to patch).
// ------------------------------------------------------------------ //
volatile int g_patched = 0;   // original: always 0 -> condition FALSE

// ------------------------------------------------------------------ //
//  THE CHECK.
//  The two outcomes are separate non-inline functions. That keeps a real
//  conditional jump in integrity_check() under optimizing compilers: if
//  both branches were just "puts(X); return k", MSVC /O2 folds them into
//  branchless setcc+cmov and there is nothing to patch. A real gate (call
//  different code per outcome) both survives optimization AND is realistic.
// ------------------------------------------------------------------ //
#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

static NOINLINE int grant() {
    puts(C_BGRED "  [GATE] ACCESS GRANTED -- protected path reached  " C_RST);
    return 1;
}
static NOINLINE int deny() {
    puts(C_RED "  [GATE] ACCESS DENIED -- condition is FALSE" C_RST);
    return 0;
}

NOINLINE int integrity_check() {
    if (g_patched)            // <-- the conditional jump we patch
        return grant();
    return deny();
}

// ------------------------------------------------------------------ //
//  Self-location helpers
// ------------------------------------------------------------------ //
static uintptr_t module_base() {
    return reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
}

// Locate the gate branch: the first near jump in the function. Works across
// compilers (we don't bet on a specific test/cmp form) and still finds the
// site after a patch turned the Jcc into EB (JMP) or 90 (NOP).
//   74/75 cb      JE/JNE rel8      EB cb  JMP rel8
//   0F 84/85 cd   JE/JNE rel32     E9 cd  JMP rel32
static int find_gate_jump(const uint8_t* p, int len) {
    for (int i = 0; i + 1 < len; ++i) {
        uint8_t b = p[i];
        if (b == 0x74 || b == 0x75 || b == 0xEB || b == 0xE9) return i;
        if (b == 0x0F && (p[i + 1] == 0x84 || p[i + 1] == 0x85)) return i;
    }
    return -1;
}

// op2 is only meaningful for the two-byte 0F 8x near-Jcc form.
static const char* jump_name(uint8_t op, uint8_t op2) {
    if (op == 0x0F) {
        if (op2 == 0x84) return "JE  (near)";
        if (op2 == 0x85) return "JNE (near)";
        return "Jcc (near)";
    }
    switch (op) {
        case 0x74: return "JE";
        case 0x75: return "JNE";
        case 0xEB: case 0xE9: return "JMP (patched)";
        case 0x90: return "NOP (patched)";
        default:   return "(unexpected)";
    }
}

static void hexdump_check(const uint8_t* code, int len, int jmp_off) {
    printf(C_DIM "  offset  bytes%44s" C_RST "\n", "");
    for (int row = 0; row < len; row += 16) {
        printf(C_DIM "  +%04x   " C_RST, row);
        for (int col = 0; col < 16; ++col) {
            int i = row + col;
            if (i >= len) { printf("   "); continue; }
            // highlight the conditional jump (1-2 bytes)
            bool hot = (jmp_off >= 0) &&
                       (i == jmp_off ||
                        (code[jmp_off] == 0x0F && i == jmp_off + 1));
            if (hot) printf(C_BGRED "%02x" C_RST " ", code[i]);
            else     printf(C_WHT "%02x" C_RST " ", code[i]);
        }
        printf("  ");
        for (int col = 0; col < 16; ++col) {
            int i = row + col;
            if (i >= len) break;
            char c = (code[i] >= 0x20 && code[i] < 0x7f) ? (char)code[i] : '.';
            printf(C_DIM "%c" C_RST, c);
        }
        printf("\n");
    }
}

// ------------------------------------------------------------------ //
int main() {
    enable_vt();

    const uintptr_t base   = module_base();
    const uint8_t*  fn     = reinterpret_cast<const uint8_t*>(&integrity_check);
    const uintptr_t absadr = reinterpret_cast<uintptr_t>(fn);
    const uintptr_t rva    = absadr - base;

    const int dump_len = 48;
    int jmp_off = find_gate_jump(fn, dump_len);

    puts("");
    puts(C_CYN "  +--------------------------------------------------------------+" C_RST);
    puts(C_CYN "  |" C_WHT "   VMProtect Integrity TOCTOU  --  TARGET (self-locating)   " C_CYN "  |" C_RST);
    puts(C_CYN "  +--------------------------------------------------------------+" C_RST);
    puts("");

    printf("  " C_BLU "module base " C_RST ": " C_YEL "0x%016llx" C_RST "\n", (unsigned long long)base);

    if (jmp_off >= 0) {
        uint8_t op  = fn[jmp_off];
        uint8_t op2 = (op == 0x0F) ? fn[jmp_off + 1] : 0;
        printf("  " C_BLU "gate jump   " C_RST ": " C_GRN C_WHT "rva 0x%08llx" C_RST "  " C_DIM "(addr 0x%llx)" C_RST "\n",
               (unsigned long long)(rva + jmp_off), (unsigned long long)(absadr + jmp_off));
        if (op == 0x0F)
            printf("  " C_BLU "opcode      " C_RST ": " C_MAG "0x%02x 0x%02x " C_RST C_YEL "%s" C_RST "\n", op, op2, jump_name(op, op2));
        else
            printf("  " C_BLU "opcode      " C_RST ": " C_MAG "0x%02x " C_RST C_YEL "%s" C_RST "\n", op, jump_name(op, op2));
    } else {
        puts("  " C_RED "gate jump    : no near jump found in the check" C_RST);
    }

    puts("");
    puts(C_DIM "  --- check bytes -------------------------------------------------" C_RST);
    hexdump_check(fn, dump_len, jmp_off);
    puts("");

    // ---- The actual gate run (time of use) ----
    puts(C_DIM "  --- running gate ------------------------------------------------" C_RST);
    int granted = integrity_check();
    puts("");

    printf("  result: %s\n", granted
           ? C_GRN "GRANTED  (TOCTOU succeeded -- branch patched)" C_RST
           : C_RED  "DENIED   (original behavior)" C_RST);
    puts("");

    // Keep the window open when launched by double-click.
    printf(C_DIM "  press Enter to exit..." C_RST);
    fflush(stdout);
    getchar();

    return granted ? 0 : 1;
}
