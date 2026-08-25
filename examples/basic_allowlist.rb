# frozen_string_literal: true

# WARNING: load! is irreversible. This example loads only in a forked child.
require "libseccomp"

required = %i[
  read write close exit exit_group rt_sigreturn rt_sigaction rt_sigprocmask futex mmap munmap
  mprotect madvise brk clock_gettime getpid gettid sigaltstack fstat newfstatat getrandom
]
filter = Seccomp::Filter.new(:kill_process)
required.each { |syscall| filter.allow(syscall) }

pid = fork do
  filter.load!
  $stdout.syswrite("sandbox active\n")
  Process.exit!(0)
end
_, status = Process.waitpid2(pid)
filter.close
abort "sandbox child failed" unless status.success?
