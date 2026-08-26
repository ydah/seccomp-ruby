#ifndef SECCOMP_EXT_H
#define SECCOMP_EXT_H

#include "ruby.h"
#include <seccomp.h>

typedef struct {
    scmp_filter_ctx ctx;
    int loaded;
    int notify_fd;
    int in_transaction;
    int has_notification;
    int notification_used;
    int transaction_has_notification;
} seccomp_filter_t;

extern VALUE mSeccomp;
extern VALUE mSeccompLowLevel;
extern VALUE cSeccompContext;
extern VALUE eSeccompClosedFilterError;
extern const rb_data_type_t seccomp_filter_type;

seccomp_filter_t *seccomp_ext_filter_check(VALUE object);
VALUE seccomp_ext_uint32(uint32_t value);
uint32_t seccomp_ext_num_to_uint32(VALUE value, const char *name);
int seccomp_ext_num_to_int(VALUE value, const char *name);
uint64_t seccomp_ext_num_to_uint64(VALUE value, const char *name);

void seccomp_ext_init_constants(void);
void seccomp_ext_init_filter(void);
void seccomp_ext_init_syscall(void);
void seccomp_ext_init_notify(void);
void seccomp_ext_init_util(void);

#endif
