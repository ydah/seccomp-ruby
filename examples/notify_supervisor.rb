# frozen_string_literal: true

# WARNING: load! is irreversible. This example loads only in a forked child.
# Pointer arguments must be read before valid? is rechecked to reduce TOCTOU risk.
require "fiddle"
require "libseccomp"

pid = fork do
  queue = Queue.new
  supervisor = Thread.new do
    notification = queue.pop.receive(timeout: 5)
    notification.valid? ? notification.continue! : nil
  end
  filter = Seccomp::Filter.new(:allow)
  filter.notify(:getppid)
  filter.load!
  queue << filter.notifier

  syscall = Fiddle::Function.new(Fiddle::Handle::DEFAULT["syscall"],
                                 [Fiddle::TYPE_LONG], Fiddle::TYPE_LONG)
  syscall.call(Seccomp::Syscall.number(:getppid))
  supervisor.join
  Process.exit!(0)
end
_, status = Process.waitpid2(pid)
abort "sandbox child failed" unless status.success?
