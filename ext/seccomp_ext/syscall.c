#include "seccomp_ext.h"
#include <stdlib.h>

static VALUE
seccomp_ext_arch_resolve_name(VALUE self, VALUE name)
{
    (void)self;
    Check_Type(name, T_STRING);
    return seccomp_ext_uint32(seccomp_arch_resolve_name(StringValueCStr(name)));
}

static VALUE
seccomp_ext_arch_native(VALUE self)
{
    (void)self;
    return seccomp_ext_uint32(seccomp_arch_native());
}

static VALUE
seccomp_ext_syscall_resolve_name(VALUE self, VALUE name)
{
    (void)self;
    Check_Type(name, T_STRING);
    return INT2NUM(seccomp_syscall_resolve_name(StringValueCStr(name)));
}

static VALUE
seccomp_ext_syscall_resolve_name_arch(VALUE self, VALUE arch, VALUE name)
{
    (void)self;
    Check_Type(name, T_STRING);
    return INT2NUM(seccomp_syscall_resolve_name_arch(
        seccomp_ext_num_to_uint32(arch, "arch"), StringValueCStr(name)));
}

static VALUE
seccomp_ext_syscall_resolve_name_rewrite(VALUE self, VALUE arch, VALUE name)
{
    (void)self;
    Check_Type(name, T_STRING);
    return INT2NUM(seccomp_syscall_resolve_name_rewrite(
        seccomp_ext_num_to_uint32(arch, "arch"), StringValueCStr(name)));
}

static VALUE
seccomp_ext_syscall_resolve_num_arch(VALUE self, VALUE arch, VALUE number)
{
    char *name;
    VALUE result;

    (void)self;
    name = seccomp_syscall_resolve_num_arch(seccomp_ext_num_to_uint32(arch, "arch"),
                                            seccomp_ext_num_to_int(number, "number"));
    if (name == NULL)
        return Qnil;
    result = rb_str_new_cstr(name);
    free(name);
    return result;
}

void
seccomp_ext_init_syscall(void)
{
    rb_define_singleton_method(mSeccompLowLevel, "arch_resolve_name",
                               seccomp_ext_arch_resolve_name, 1);
    rb_define_singleton_method(mSeccompLowLevel, "arch_native", seccomp_ext_arch_native, 0);
    rb_define_singleton_method(mSeccompLowLevel, "syscall_resolve_name",
                               seccomp_ext_syscall_resolve_name, 1);
    rb_define_singleton_method(mSeccompLowLevel, "syscall_resolve_name_arch",
                               seccomp_ext_syscall_resolve_name_arch, 2);
    rb_define_singleton_method(mSeccompLowLevel, "syscall_resolve_name_rewrite",
                               seccomp_ext_syscall_resolve_name_rewrite, 2);
    rb_define_singleton_method(mSeccompLowLevel, "syscall_resolve_num_arch",
                               seccomp_ext_syscall_resolve_num_arch, 2);
}
