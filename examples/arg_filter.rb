# frozen_string_literal: true

# WARNING: load! is irreversible. This example loads only in a forked child.
require "libseccomp"

pid = fork do
  filter = Seccomp::Filter.new(:allow)
  filter.deny(:write, filter.arg(0).eq($stdout.fileno), errno: Errno::EPERM)
  filter.load!
  begin
    $stdout.write("blocked\n")
  rescue Errno::EPERM
    $stderr.write("writes to stdout are blocked\n")
  end
  Process.exit!(0)
end
Process.waitpid(pid)
