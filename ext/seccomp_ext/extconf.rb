# frozen_string_literal: true

require "mkmf"

abort "libseccomp is Linux-only" unless RUBY_PLATFORM.include?("linux")
abort "seccomp.h is required" unless have_header("seccomp.h")
abort "libseccomp is required" unless have_library("seccomp", "seccomp_init")
abort "libseccomp >= 2.5 is required" unless have_func("seccomp_notify_alloc", "seccomp.h")

%w[
  seccomp_notify_addfd
  seccomp_transaction_start
  seccomp_transaction_commit
  seccomp_transaction_reject
  seccomp_precompute
  seccomp_export_bpf_mem
].each { |function| have_func(function, "seccomp.h") }

if have_macro("SECCOMP_IOCTL_NOTIF_ADDFD", %w[seccomp.h sys/ioctl.h])
  # mkmf exposes extra compiler definitions through this global.
  # rubocop:disable-next Style/GlobalVars
  $defs << "-DHAVE_SECCOMP_IOCTL_NOTIF_ADDFD"
end

%w[
  SCMP_ACT_TRAPX
  SCMP_ARCH_LOONGARCH64
  SCMP_ARCH_M68K
  SCMP_ARCH_SH
  SCMP_ARCH_SHEB
  SCMP_ARCH_RISCV64
].each do |macro|
  # mkmf exposes extra compiler definitions through this global.
  # rubocop:disable-next Style/GlobalVars
  $defs << "-DHAVE_#{macro}" if have_macro(macro, "seccomp.h")
end

%w[
  SCMP_FLTATR_CTL_WAITKILL
  SCMP_FLTATR_API_SYSRAWRC
  SCMP_FLTATR_CTL_OPTIMIZE
].each { |constant| have_const(constant, "seccomp.h") }

have_struct_member("struct seccomp_notif_addfd", "newfd_flags", "seccomp.h")
create_makefile("seccomp_ext")
