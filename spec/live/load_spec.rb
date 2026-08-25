# frozen_string_literal: true

require "fiddle"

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
end
