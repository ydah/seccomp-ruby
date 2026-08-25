# frozen_string_literal: true

# WARNING: load! is irreversible. This example loads only in a forked child.
require "libseccomp"

pid = fork do
  filter = Seccomp::Filter.new(:allow)
  filter.deny(:openat, errno: Errno::EPERM)
  filter.load!
  begin
    File.read("/etc/hostname")
  rescue Errno::EPERM
    $stdout.syswrite("openat denied with EPERM\n")
  end
  Process.exit!(0)
end
_, status = Process.waitpid2(pid)
abort "sandbox child failed" unless status.success?
