#include "seccomp_ext.h"

#define CONST(module, name, value) rb_define_const((module), (name), seccomp_ext_uint32(value))

void
seccomp_ext_init_constants(void)
{
    VALUE action = rb_define_module_under(mSeccomp, "Action");
    VALUE arch = rb_define_module_under(mSeccomp, "Arch");
    VALUE compare = rb_define_module_under(mSeccomp, "Compare");
    VALUE attribute = rb_define_module_under(mSeccomp, "FilterAttr");

    CONST(action, "KILL_PROCESS", SCMP_ACT_KILL_PROCESS);
    CONST(action, "KILL_THREAD", SCMP_ACT_KILL_THREAD);
    CONST(action, "KILL", SCMP_ACT_KILL);
    CONST(action, "TRAP", SCMP_ACT_TRAP);
    CONST(action, "NOTIFY", SCMP_ACT_NOTIFY);
    CONST(action, "LOG", SCMP_ACT_LOG);
    CONST(action, "ALLOW", SCMP_ACT_ALLOW);
#ifdef HAVE_SCMP_ACT_TRAPX
    CONST(action, "TRAPX", SCMP_ACT_TRAPX(0));
#endif

#ifdef SCMP_ARCH_NATIVE
    CONST(arch, "NATIVE", SCMP_ARCH_NATIVE);
#endif
#ifdef SCMP_ARCH_X86
    CONST(arch, "X86", SCMP_ARCH_X86);
#endif
#ifdef SCMP_ARCH_X86_64
    CONST(arch, "X86_64", SCMP_ARCH_X86_64);
#endif
#ifdef SCMP_ARCH_X32
    CONST(arch, "X32", SCMP_ARCH_X32);
#endif
#ifdef SCMP_ARCH_ARM
    CONST(arch, "ARM", SCMP_ARCH_ARM);
#endif
#ifdef SCMP_ARCH_AARCH64
    CONST(arch, "AARCH64", SCMP_ARCH_AARCH64);
#endif
#ifdef SCMP_ARCH_LOONGARCH64
    CONST(arch, "LOONGARCH64", SCMP_ARCH_LOONGARCH64);
#endif
#ifdef SCMP_ARCH_M68K
    CONST(arch, "M68K", SCMP_ARCH_M68K);
#endif
#ifdef SCMP_ARCH_MIPS
    CONST(arch, "MIPS", SCMP_ARCH_MIPS);
#endif
#ifdef SCMP_ARCH_MIPS64
    CONST(arch, "MIPS64", SCMP_ARCH_MIPS64);
#endif
#ifdef SCMP_ARCH_MIPS64N32
    CONST(arch, "MIPS64N32", SCMP_ARCH_MIPS64N32);
#endif
#ifdef SCMP_ARCH_MIPSEL
    CONST(arch, "MIPSEL", SCMP_ARCH_MIPSEL);
#endif
#ifdef SCMP_ARCH_MIPSEL64
    CONST(arch, "MIPSEL64", SCMP_ARCH_MIPSEL64);
#endif
#ifdef SCMP_ARCH_MIPSEL64N32
    CONST(arch, "MIPSEL64N32", SCMP_ARCH_MIPSEL64N32);
#endif
#ifdef SCMP_ARCH_PPC
    CONST(arch, "PPC", SCMP_ARCH_PPC);
#endif
#ifdef SCMP_ARCH_PPC64
    CONST(arch, "PPC64", SCMP_ARCH_PPC64);
#endif
#ifdef SCMP_ARCH_PPC64LE
    CONST(arch, "PPC64LE", SCMP_ARCH_PPC64LE);
#endif
#ifdef SCMP_ARCH_S390
    CONST(arch, "S390", SCMP_ARCH_S390);
#endif
#ifdef SCMP_ARCH_S390X
    CONST(arch, "S390X", SCMP_ARCH_S390X);
#endif
#ifdef SCMP_ARCH_PARISC
    CONST(arch, "PARISC", SCMP_ARCH_PARISC);
#endif
#ifdef SCMP_ARCH_PARISC64
    CONST(arch, "PARISC64", SCMP_ARCH_PARISC64);
#endif
#ifdef SCMP_ARCH_RISCV64
    CONST(arch, "RISCV64", SCMP_ARCH_RISCV64);
#endif
#ifdef SCMP_ARCH_SH
    CONST(arch, "SH", SCMP_ARCH_SH);
#endif
#ifdef SCMP_ARCH_SHEB
    CONST(arch, "SHEB", SCMP_ARCH_SHEB);
#endif

    CONST(compare, "NE", SCMP_CMP_NE);
    CONST(compare, "LT", SCMP_CMP_LT);
    CONST(compare, "LE", SCMP_CMP_LE);
    CONST(compare, "EQ", SCMP_CMP_EQ);
    CONST(compare, "GE", SCMP_CMP_GE);
    CONST(compare, "GT", SCMP_CMP_GT);
    CONST(compare, "MASKED_EQ", SCMP_CMP_MASKED_EQ);

    CONST(attribute, "ACT_DEFAULT", SCMP_FLTATR_ACT_DEFAULT);
    CONST(attribute, "ACT_BADARCH", SCMP_FLTATR_ACT_BADARCH);
    CONST(attribute, "CTL_NNP", SCMP_FLTATR_CTL_NNP);
    CONST(attribute, "CTL_TSYNC", SCMP_FLTATR_CTL_TSYNC);
    CONST(attribute, "API_TSKIP", SCMP_FLTATR_API_TSKIP);
    CONST(attribute, "CTL_LOG", SCMP_FLTATR_CTL_LOG);
    CONST(attribute, "CTL_SSB", SCMP_FLTATR_CTL_SSB);
#ifdef HAVE_CONST_SCMP_FLTATR_CTL_OPTIMIZE
    CONST(attribute, "CTL_OPTIMIZE", SCMP_FLTATR_CTL_OPTIMIZE);
#endif
#ifdef HAVE_CONST_SCMP_FLTATR_API_SYSRAWRC
    CONST(attribute, "API_SYSRAWRC", SCMP_FLTATR_API_SYSRAWRC);
#endif
#ifdef HAVE_CONST_SCMP_FLTATR_CTL_WAITKILL
    CONST(attribute, "CTL_WAITKILL", SCMP_FLTATR_CTL_WAITKILL);
#endif

    rb_define_const(mSeccompLowLevel, "NR_SCMP_ERROR", INT2NUM(__NR_SCMP_ERROR));
    rb_define_const(mSeccompLowLevel, "NR_SCMP_UNDEF", INT2NUM(__NR_SCMP_UNDEF));
#ifdef SECCOMP_USER_NOTIF_FLAG_CONTINUE
    CONST(mSeccompLowLevel, "USER_NOTIF_FLAG_CONTINUE", SECCOMP_USER_NOTIF_FLAG_CONTINUE);
#endif
#ifdef SECCOMP_ADDFD_FLAG_SETFD
    CONST(mSeccompLowLevel, "ADDFD_FLAG_SETFD", SECCOMP_ADDFD_FLAG_SETFD);
#endif
#ifdef SECCOMP_ADDFD_FLAG_SEND
    CONST(mSeccompLowLevel, "ADDFD_FLAG_SEND", SECCOMP_ADDFD_FLAG_SEND);
#endif
}
