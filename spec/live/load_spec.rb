# frozen_string_literal: true

require "fiddle"
require "fcntl"

RSpec.describe "loaded filters", :live do
  include ForkHelper

  let(:getppid) do
    syscall = Fiddle::Function.new(Fiddle::Handle::DEFAULT["syscall"],
                                   [Fiddle::TYPE_LONG], Fiddle::TYPE_LONG)
    -> { syscall.call(Seccomp::Syscall.number(:getppid)) }
  end

  it "returns the configured errno" do
    payload, status = in_sandbox do
      getpid = Fiddle::Function.new(Fiddle::Handle::DEFAULT["syscall"],
                                    [Fiddle::TYPE_LONG], Fiddle::TYPE_LONG)
      filter = Seccomp::Filter.new(:allow)
      filter.deny(:getpid, errno: Errno::EPERM)
      filter.load!
      [getpid.call(Seccomp::Syscall.number(:getpid)), Fiddle.last_error]
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, [-1, Errno::EPERM::Errno]])
  end

  it "kills a process with KILL_PROCESS" do
    payload, status = in_sandbox do
      filter = Seccomp::Filter.new(:allow)
      filter.kill(:getppid)
      filter.load!
      getppid.call
    end

    expect(payload).to be_empty
    expect(status).to be_signaled
  end

  it "raises SIGSYS with TRAP" do
    payload, status = in_sandbox do
      signal = Fiddle::Function.new(Fiddle::Handle::DEFAULT["signal"],
                                    [Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP], Fiddle::TYPE_VOIDP)
      signal.call(Signal.list.fetch("SYS"), 0)
      filter = Seccomp::Filter.new(:allow)
      filter.trap(:getppid)
      filter.load!
      getppid.call
    end

    expect(payload).to be_empty
    expect(status.termsig).to eq(Signal.list.fetch("SYS"))
  end

  it "filters selected syscall arguments" do
    payload, status = in_sandbox do
      probe, peer = IO.pipe
      filter = Seccomp::Filter.new(:allow)
      filter.deny(:close, filter.arg(0).eq(probe.fileno), errno: Errno::EPERM)
      filter.load!
      begin
        probe.close
        :not_blocked
      rescue Errno::EPERM
        peer.close
        :blocked
      end
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq(%i[ok blocked])
  end

  it "keeps masked comparison mask and value in the kernel order" do
    payload, status = in_sandbox do
      probe, peer = IO.pipe
      filter = Seccomp::Filter.new(:allow)
      comparison = filter.arg(0).masked_eq(mask: 0xFF, value: probe.fileno & 0xFF)
      filter.deny(:close, comparison, errno: Errno::EPERM)
      filter.load!
      begin
        probe.close
        :not_blocked
      rescue Errno::EPERM
        peer.close
        :blocked
      end
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq(%i[ok blocked])
  end

  it "sets no_new_privs" do
    payload, status = in_sandbox do
      prctl = Fiddle::Function.new(Fiddle::Handle::DEFAULT["prctl"],
                                   [Fiddle::TYPE_INT, Fiddle::TYPE_LONG, Fiddle::TYPE_LONG,
                                    Fiddle::TYPE_LONG, Fiddle::TYPE_LONG], Fiddle::TYPE_INT)
      filter = Seccomp::Filter.new(:allow)
      filter.no_new_privs = true
      filter.load!
      prctl.call(39, 0, 0, 0, 0) # PR_GET_NO_NEW_PRIVS
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, 1])
  end

  it "is inherited by forked children" do
    payload, status = in_sandbox do
      filter = Seccomp::Filter.new(:allow)
      filter.kill(:getppid)
      filter.load!
      child = fork do
        getppid.call
        Process.exit!(0)
      end
      _, child_status = Process.waitpid2(child)
      child_status.signaled?
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, true])
  end

  it "leaves file descriptor zero closed without notification rules" do
    payload, status = in_sandbox do
      close_fd = Fiddle::Function.new(Fiddle::Handle::DEFAULT["close"],
                                      [Fiddle::TYPE_INT], Fiddle::TYPE_INT)
      fcntl = Fiddle::Function.new(Fiddle::Handle::DEFAULT["fcntl"],
                                   [Fiddle::TYPE_INT, Fiddle::TYPE_INT], Fiddle::TYPE_INT)

      close_fd.call(0)
      Seccomp::Filter.open(:allow, &:load!)
      plain = fcntl.call(0, Fcntl::F_GETFD)

      filter = Seccomp::Filter.new(:allow)
      filter.notify(:getppid)
      filter.reset
      filter.load!
      reset = fcntl.call(0, Fcntl::F_GETFD)
      filter.close
      [plain, reset]
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, [-1, -1]])
  end

  it "restores notification state after a rejected transaction" do
    skip "transaction API unavailable" unless Seccomp.supports?(:transaction)

    payload, status = in_sandbox do
      close_fd = Fiddle::Function.new(Fiddle::Handle::DEFAULT["close"],
                                      [Fiddle::TYPE_INT], Fiddle::TYPE_INT)
      fcntl = Fiddle::Function.new(Fiddle::Handle::DEFAULT["fcntl"],
                                   [Fiddle::TYPE_INT, Fiddle::TYPE_INT], Fiddle::TYPE_INT)
      filter = Seccomp::Filter.new(:allow)
      begin
        filter.transaction do
          filter.notify(:getppid)
          raise "rollback"
        end
      rescue RuntimeError
        nil
      end
      rejected = begin
        filter.load!
        false
      rescue Seccomp::NotSupportedError
        true
      end
      filter.reset
      close_fd.call(0)
      filter.load!
      descriptor_zero = fcntl.call(0, Fcntl::F_GETFD)
      filter.close

      notification_filter = Seccomp::Filter.new(:allow)
      notification_filter.notify(:getppid)
      notification_filter.load!
      listener = notification_filter.notifier.instance_variable_get(:@fd)
      notification_filter.close
      [rejected, descriptor_zero, listener]
    end

    expect(status).to be_success
    rejected, descriptor_zero, listener = Marshal.load(payload).last
    expect(rejected).to be(true)
    expect(descriptor_zero).to eq(-1)
    expect(listener).to be_positive
  end

  it "does not close a failed-load reservation after an earlier filter load" do
    payload, status = in_sandbox(timeout: 3) do
      close_fd = Fiddle::Function.new(Fiddle::Handle::DEFAULT["close"],
                                      [Fiddle::TYPE_INT], Fiddle::TYPE_INT)
      fcntl = Fiddle::Function.new(Fiddle::Handle::DEFAULT["fcntl"],
                                   [Fiddle::TYPE_INT, Fiddle::TYPE_INT], Fiddle::TYPE_INT)
      close_fd.call(0)
      owner = Seccomp::Filter.new(:allow)
      owner.kill(:close, owner.arg(0).eq(0))
      owner.load!

      filter = Seccomp::Filter.new(:allow)
      filter.notify(:getppid)
      filter.remove_arch(:native)
      result = Seccomp::LowLevel.load(filter.__send__(:context))
      [result, fcntl.call(0, Fcntl::F_GETFD)]
    end

    expect(status).to be_success
    result, descriptor_zero = Marshal.load(payload).last
    expect(result).to be_negative
    expect(descriptor_zero).to be >= 0
  end

  it "closes a failed-load reservation before any filter load" do
    payload, status = in_sandbox do
      close_fd = Fiddle::Function.new(Fiddle::Handle::DEFAULT["close"],
                                      [Fiddle::TYPE_INT], Fiddle::TYPE_INT)
      fcntl = Fiddle::Function.new(Fiddle::Handle::DEFAULT["fcntl"],
                                   [Fiddle::TYPE_INT, Fiddle::TYPE_INT], Fiddle::TYPE_INT)
      close_fd.call(0)
      filter = Seccomp::Filter.new(:allow)
      filter.notify(:getppid)
      filter.remove_arch(:native)
      result = Seccomp::LowLevel.load(filter.__send__(:context))
      [result, fcntl.call(0, Fcntl::F_GETFD)]
    end

    expect(status).to be_success
    expect(Marshal.load(payload).last).to eq([-Errno::EINVAL::Errno, -1])
  end
end
