#include "seccomp_ext.h"
#include <errno.h>
#include <ruby/thread.h>
#include <string.h>
#include <sys/ioctl.h>

struct seccomp_receive_args {
    int fd;
    struct seccomp_notif *request;
    int rc;
};

static void *
seccomp_ext_notify_receive_without_gvl(void *pointer)
{
    struct seccomp_receive_args *args = pointer;

    args->rc = seccomp_notify_receive(args->fd, args->request);
    return NULL;
}

static VALUE
seccomp_ext_notify_receive_free(VALUE pointer)
{
    struct seccomp_receive_args *args = (struct seccomp_receive_args *)pointer;

    seccomp_notify_free(args->request, NULL);
    args->request = NULL;
    return Qnil;
}

static VALUE
seccomp_ext_notify_receive_call(VALUE pointer)
{
    struct seccomp_receive_args *args = (struct seccomp_receive_args *)pointer;
    VALUE result;
    VALUE values;
    uint64_t request_args[6];
    int index;

    do {
        rb_thread_call_without_gvl(seccomp_ext_notify_receive_without_gvl,
                                   args, RUBY_UBF_IO, NULL);
    } while (args->rc == -EINTR);
    if (args->rc < 0)
        return rb_ary_new_from_args(2, INT2NUM(args->rc), Qnil);

    result = rb_hash_new();
    rb_hash_aset(result, ID2SYM(rb_intern("id")), ULL2NUM(args->request->id));
    rb_hash_aset(result, ID2SYM(rb_intern("pid")), UINT2NUM(args->request->pid));
    rb_hash_aset(result, ID2SYM(rb_intern("flags")), UINT2NUM(args->request->flags));
    rb_hash_aset(result, ID2SYM(rb_intern("syscall")), INT2NUM(args->request->data.nr));
    rb_hash_aset(result, ID2SYM(rb_intern("arch")),
                 seccomp_ext_uint32(args->request->data.arch));
    rb_hash_aset(result, ID2SYM(rb_intern("instruction_pointer")),
                 ULL2NUM(args->request->data.instruction_pointer));
    memcpy(request_args, args->request->data.args, sizeof(request_args));
    values = rb_ary_new_capa(6);
    for (index = 0; index < 6; index++)
        rb_ary_push(values, ULL2NUM(request_args[index]));
    rb_hash_aset(result, ID2SYM(rb_intern("args")), values);
    return rb_ary_new_from_args(2, INT2NUM(0), result);
}

static VALUE
seccomp_ext_notify_fd(VALUE self, VALUE object)
{
    seccomp_filter_t *filter = seccomp_ext_filter_check(object);

    (void)self;
    return INT2NUM(seccomp_notify_fd(filter->ctx));
}

static VALUE
seccomp_ext_notify_receive(VALUE self, VALUE fd_value)
{
    struct seccomp_receive_args args = {
        .fd = seccomp_ext_num_to_int(fd_value, "fd"),
        .request = NULL,
        .rc = 0,
    };
    int rc;

    (void)self;
    rc = seccomp_notify_alloc(&args.request, NULL);
    if (rc < 0)
        return rb_ary_new_from_args(2, INT2NUM(rc), Qnil);
    return rb_ensure(seccomp_ext_notify_receive_call, (VALUE)&args,
                     seccomp_ext_notify_receive_free, (VALUE)&args);
}

static VALUE
seccomp_ext_notify_respond(VALUE self, VALUE fd_value, VALUE id, VALUE value,
                           VALUE error, VALUE flags)
{
    struct seccomp_notif_resp *response = NULL;
    uint64_t response_id;
    int64_t response_value;
    int response_error;
    uint32_t response_flags;
    int fd;
    int rc;

    (void)self;
    response_id = seccomp_ext_num_to_uint64(id, "id");
    if (!RB_INTEGER_TYPE_P(value))
        rb_raise(rb_eTypeError, "value must be an Integer");
    response_value = NUM2LL(value);
    response_error = seccomp_ext_num_to_int(error, "error");
    response_flags = seccomp_ext_num_to_uint32(flags, "flags");
    fd = seccomp_ext_num_to_int(fd_value, "fd");
    rc = seccomp_notify_alloc(NULL, &response);
    if (rc < 0)
        return INT2NUM(rc);
    response->id = response_id;
    response->val = response_value;
    response->error = response_error;
    response->flags = response_flags;
    rc = seccomp_notify_respond(fd, response);
    seccomp_notify_free(NULL, response);
    return INT2NUM(rc);
}

static VALUE
seccomp_ext_notify_id_valid(VALUE self, VALUE fd_value, VALUE id)
{
    (void)self;
    return INT2NUM(seccomp_notify_id_valid(seccomp_ext_num_to_int(fd_value, "fd"),
                                           seccomp_ext_num_to_uint64(id, "id")));
}

static VALUE
seccomp_ext_notify_addfd(VALUE self, VALUE fd_value, VALUE id, VALUE flags,
                         VALUE source_fd, VALUE new_fd, VALUE new_fd_flags)
{
#if defined(HAVE_SECCOMP_NOTIFY_ADDFD) || defined(HAVE_SECCOMP_IOCTL_NOTIF_ADDFD)
    uint32_t target_flags = seccomp_ext_num_to_uint32(new_fd_flags, "new fd flags");
    struct seccomp_notif_addfd addfd = {
        .id = seccomp_ext_num_to_uint64(id, "id"),
        .flags = seccomp_ext_num_to_uint32(flags, "flags"),
        .srcfd = seccomp_ext_num_to_uint32(source_fd, "source fd"),
        .newfd = seccomp_ext_num_to_uint32(new_fd, "new fd"),
#ifdef HAVE_STRUCT_SECCOMP_NOTIF_ADDFD_NEWFD_FLAGS
        .newfd_flags = target_flags,
#endif
    };
    int fd = seccomp_ext_num_to_int(fd_value, "fd");

    (void)self;
#ifndef HAVE_STRUCT_SECCOMP_NOTIF_ADDFD_NEWFD_FLAGS
    if (target_flags != 0)
        rb_raise(rb_path2class("Seccomp::NotSupportedError"),
                 "new fd flags are unavailable with these headers");
#endif
#ifdef HAVE_SECCOMP_NOTIFY_ADDFD
    return INT2NUM(seccomp_notify_addfd(fd, &addfd));
#else
    {
        int rc = ioctl(fd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);

        return INT2NUM(rc < 0 ? -errno : rc);
    }
#endif
#else
    (void)self;
    (void)fd_value;
    (void)id;
    (void)flags;
    (void)source_fd;
    (void)new_fd;
    (void)new_fd_flags;
    rb_raise(rb_path2class("Seccomp::NotSupportedError"), "seccomp_notify_addfd unavailable");
#endif
}

void
seccomp_ext_init_notify(void)
{
    rb_define_singleton_method(mSeccompLowLevel, "notify_fd", seccomp_ext_notify_fd, 1);
    rb_define_singleton_method(mSeccompLowLevel, "notify_receive", seccomp_ext_notify_receive, 1);
    rb_define_singleton_method(mSeccompLowLevel, "notify_respond", seccomp_ext_notify_respond, 5);
    rb_define_singleton_method(mSeccompLowLevel, "notify_id_valid", seccomp_ext_notify_id_valid, 2);
    rb_define_singleton_method(mSeccompLowLevel, "notify_addfd", seccomp_ext_notify_addfd, 6);
}
