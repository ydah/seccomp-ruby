#include "seccomp_ext.h"

VALUE mSeccomp;
VALUE mSeccompLowLevel;
VALUE cSeccompContext;
VALUE eSeccompClosedFilterError;

void
Init_seccomp_ext(void)
{
    mSeccomp = rb_define_module("Seccomp");
    mSeccompLowLevel = rb_define_module_under(mSeccomp, "LowLevel");
    eSeccompClosedFilterError = rb_path2class("Seccomp::ClosedFilterError");

    seccomp_ext_init_util();
    seccomp_ext_init_constants();
    seccomp_ext_init_filter();
    seccomp_ext_init_syscall();
    seccomp_ext_init_notify();
}
