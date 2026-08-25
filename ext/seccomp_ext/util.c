#include "seccomp_ext.h"
#include <limits.h>

VALUE
seccomp_ext_uint32(uint32_t value)
{
    return ULONG2NUM(value);
}

uint32_t
seccomp_ext_num_to_uint32(VALUE value, const char *name)
{
    unsigned long long number;

    if (!RB_INTEGER_TYPE_P(value))
        rb_raise(rb_eTypeError, "%s must be an Integer", name);
    number = NUM2ULL(value);
    if (number > UINT32_MAX)
        rb_raise(rb_eRangeError, "%s must fit in uint32", name);
    return (uint32_t)number;
}

int
seccomp_ext_num_to_int(VALUE value, const char *name)
{
    long long number;

    if (!RB_INTEGER_TYPE_P(value))
        rb_raise(rb_eTypeError, "%s must be an Integer", name);
    number = NUM2LL(value);
    if (number < INT_MIN || number > INT_MAX)
        rb_raise(rb_eRangeError, "%s must fit in int", name);
    return (int)number;
}

uint64_t
seccomp_ext_num_to_uint64(VALUE value, const char *name)
{
    if (!RB_INTEGER_TYPE_P(value))
        rb_raise(rb_eTypeError, "%s must be an Integer", name);
    if (RTEST(rb_funcall(value, rb_intern("<"), 1, INT2FIX(0))))
        rb_raise(rb_eRangeError, "%s must not be negative", name);
    return NUM2ULL(value);
}

static VALUE
seccomp_ext_version(VALUE self)
{
    const struct scmp_version *version = seccomp_version();

    (void)self;
    return rb_ary_new_from_args(3, UINT2NUM(version->major),
                               UINT2NUM(version->minor), UINT2NUM(version->micro));
}

static VALUE
seccomp_ext_api_get(VALUE self)
{
    (void)self;
    return UINT2NUM(seccomp_api_get());
}

static VALUE
seccomp_ext_api_set(VALUE self, VALUE level)
{
    (void)self;
    return INT2NUM(seccomp_api_set(seccomp_ext_num_to_uint32(level, "level")));
}

static VALUE
seccomp_ext_supports(VALUE self, VALUE feature)
{
    ID id;

    (void)self;
    if (!SYMBOL_P(feature))
        rb_raise(rb_eTypeError, "feature must be a Symbol");
    id = SYM2ID(feature);
#ifdef HAVE_SECCOMP_PRECOMPUTE
    if (id == rb_intern("precompute")) return Qtrue;
#endif
#if defined(HAVE_SECCOMP_NOTIFY_ALLOC)
    if (id == rb_intern("notify")) return Qtrue;
#endif
#if defined(HAVE_SECCOMP_NOTIFY_ADDFD) || defined(HAVE_SECCOMP_IOCTL_NOTIF_ADDFD)
    if (id == rb_intern("notify_addfd")) return Qtrue;
#endif
#if defined(HAVE_SECCOMP_TRANSACTION_START) && defined(HAVE_SECCOMP_TRANSACTION_COMMIT) && defined(HAVE_SECCOMP_TRANSACTION_REJECT)
    if (id == rb_intern("transaction")) return Qtrue;
#endif
#ifdef HAVE_SECCOMP_EXPORT_BPF_MEM
    if (id == rb_intern("bpf_mem")) return Qtrue;
#endif
#ifdef HAVE_SCMP_ACT_TRAPX
    if (id == rb_intern("trapx")) return Qtrue;
#endif
#ifdef HAVE_CONST_SCMP_FLTATR_CTL_WAITKILL
    if (id == rb_intern("wait_killable")) return Qtrue;
#endif
    return Qfalse;
}

void
seccomp_ext_init_util(void)
{
    rb_define_singleton_method(mSeccompLowLevel, "version", seccomp_ext_version, 0);
    rb_define_singleton_method(mSeccompLowLevel, "api_get", seccomp_ext_api_get, 0);
    rb_define_singleton_method(mSeccompLowLevel, "api_set", seccomp_ext_api_set, 1);
    rb_define_singleton_method(mSeccompLowLevel, "supports?", seccomp_ext_supports, 1);
}
