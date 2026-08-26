# frozen_string_literal: true

require "fiddle"
require "fcntl"

RSpec.describe "user notifications", :live do
  include ForkHelper

  let(:getppid) do
    syscall = Fiddle::Function.new(Fiddle::Handle::DEFAULT["syscall"],
                                   [Fiddle::TYPE_LONG], Fiddle::TYPE_LONG)
    -> { syscall.call(Seccomp::Syscall.number(:getppid)) }
  end

  def with_notification
    queue = Queue.new
    supervisor = Thread.new do
      notification = queue.pop.receive(timeout: 2)
      yield notification
    end
    filter = Seccomp::Filter.new(:allow)
    filter.notify(:getppid)
    filter.load!
    queue << filter.notifier
    [getppid.call, supervisor.value]
  end

  it "receives and supplies a syscall result" do
    payload, status = in_sandbox do
      with_notification do |notification|
        attributes = [notification.syscall, notification.args.length]
        notification.allow(123)
        attributes
      end
    end

    value, attributes = Marshal.load(payload).last
    expect(status).to be_success
    expect(value).to eq(123)
    expect(attributes).to eq([Seccomp::Syscall.number(:getppid), 6])
  end

  it "continues the intercepted syscall" do
    payload, status = in_sandbox do
      expected = Process.ppid
      actual, = with_notification(&:continue!)
      [actual, expected]
    end

    expect(status).to be_success
    actual, expected = Marshal.load(payload).last
    expect(actual).to eq(expected)
  end

  it "invalidates an id after responding" do
    payload, status = in_sandbox do
      _, valid = with_notification do |notification|
        notification.allow
        notification.valid?
      end
      valid
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, false])
  end

  it "invalidates an id after the target process exits" do
    payload, status = in_sandbox do
      filter = Seccomp::Filter.new(:allow)
      filter.notify(:getppid)
      filter.load!
      notifier = filter.notifier
      target = fork do
        getppid.call
        Process.exit!(0)
      end
      notification = notifier.receive(timeout: 2)
      Process.kill("KILL", target)
      Process.waitpid(target)
      notification.valid?
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, false])
  end

  it "keeps the listener through reset and closes it with the filter" do
    payload, status = in_sandbox do
      filter = Seccomp::Filter.new(:allow)
      filter.notify(:getppid)
      filter.load!
      notifier = filter.notifier
      io = notifier.instance_variable_get(:@io)
      filter.reset
      replacement = filter.notifier
      supervisor = Thread.new do
        notification = replacement.receive(timeout: 2)
        notification.allow(987)
      end
      response = getppid.call
      supervisor.value
      loaded = filter.loaded?
      before_close = io.fcntl(Fcntl::F_GETFD)
      filter.close
      begin
        io.fcntl(Fcntl::F_GETFD)
        after_close = :open
      rescue Errno::EBADF
        after_close = :closed
      end
      [loaded, response, before_close, after_close]
    end

    expect(status).to be_success
    loaded, response, before_close, after_close = Marshal.load(payload).last
    expect(loaded).to be(true)
    expect(response).to eq(987)
    expect(before_close).to be >= 0
    expect(after_close).to eq(:closed)
  end

  it "does not lend the process-global listener to another filter" do
    payload, status = in_sandbox do
      owner = Seccomp::Filter.new(:allow)
      owner.notify(:getppid)
      owner.load!
      notifier = owner.notifier

      plain = Seccomp::Filter.new(:allow)
      plain.load!
      no_listener = begin
        plain.notifier
        false
      rescue Seccomp::NotificationError
        true
      ensure
        plain.close
      end

      competing = Seccomp::Filter.new(:allow)
      competing.notify(:getppid)
      competing_rejected = begin
        competing.load!
        false
      rescue Seccomp::NotificationError
        true
      ensure
        competing.close
      end

      supervisor = Thread.new do
        notification = notifier.receive(timeout: 2)
        notification.allow(321)
      end
      result = [no_listener, competing_rejected, getppid.call, supervisor.value]
      owner.close
      result
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, [true, true, 321, nil]])
  end

  it "transfers a loaded listener when filters merge" do
    payload, status = in_sandbox do
      source = Seccomp::Filter.new(:allow)
      source.notify(:getppid)
      source.load!
      destination = Seccomp::Filter.new(:allow)
      destination.add_arch(:x86).remove_arch(:native)
      destination.merge!(source)
      source.close

      supervisor = Thread.new do
        notification = destination.notifier.receive(timeout: 2)
        notification.allow(654)
      end
      result = [destination.loaded?, getppid.call, supervisor.value]
      destination.close
      result
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, [true, 654, nil]])
  end

  it "serializes competing notification loads" do
    payload, status = in_sandbox do
      filters = Array.new(2) do
        Seccomp::Filter.new(:allow).tap { |filter| filter.notify(:getppid) }
      end
      ready = Queue.new
      start = Queue.new
      loaded = Queue.new
      finish = Queue.new
      threads = filters.map do |filter|
        Thread.new do
          ready << true
          start.pop
          begin
            filter.load!
            loaded << :loaded
            finish.pop
          rescue Seccomp::NotificationError
            loaded << :rejected
          end
        end
      end
      2.times { ready.pop }
      2.times { start << true }
      outcomes = 2.times.map { loaded.pop }.sort
      finish << true
      threads.each(&:join)
      filters.each(&:close)
      outcomes
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, %i[loaded rejected]])
  end

  it "loads a prepared notification filter after its competitor closes" do
    payload, status = in_sandbox do
      owner = Seccomp::Filter.new(:allow)
      owner.notify(:getppid)
      owner.load!
      competitor = Seccomp::Filter.new(:allow)
      competitor.notify(:getppid)

      rejected = begin
        competitor.load!
        false
      rescue Seccomp::NotificationError
        true
      end
      owner.close
      competitor.load!
      notifier = competitor.notifier
      competitor.close
      [rejected, notifier.closed?]
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, [true, true]])
  end

  it "loads a listener when file descriptor zero is available" do
    payload, status = in_sandbox do
      close_fd = Fiddle::Function.new(Fiddle::Handle::DEFAULT["close"],
                                      [Fiddle::TYPE_INT], Fiddle::TYPE_INT)
      close_fd.call(0)
      source = Seccomp::Filter.new(:allow)
      source.notify(:getppid)
      filter = Seccomp::Filter.new(:allow)
      filter.add_arch(:x86).remove_arch(:native)
      filter.merge!(source)
      filter.load!
      fd = filter.notifier.instance_variable_get(:@fd)
      filter.close
      fd
    end

    expect(status).to be_success
    expect(Marshal.load(payload).last).to be_positive
  end

  it "does not close the fd-zero reservation after loading" do
    payload, status = in_sandbox do
      close_fd = Fiddle::Function.new(Fiddle::Handle::DEFAULT["close"],
                                      [Fiddle::TYPE_INT], Fiddle::TYPE_INT)
      close_fd.call(0)
      filter = Seccomp::Filter.new(:allow)
      filter.notify(:close)
      filter.load!
      notifier = filter.notifier
      Thread.new { notifier.receive(timeout: 2).continue! }
      :loaded
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq(%i[ok loaded])
  end

  it "interrupts a blocked low-level receive" do
    payload, status = in_sandbox do
      filter = Seccomp::Filter.new(:allow)
      filter.notify(:getppid)
      filter.load!
      fd = filter.notifier.instance_variable_get(:@fd)
      receiver = Thread.new { Seccomp::LowLevel.notify_receive(fd) }
      sleep 0.05
      receiver.kill
      interrupted = !receiver.join(1).nil?
      filter.close
      interrupted
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, true])
  end

  it "unblocks a receiver when its filter closes" do
    payload, status = in_sandbox do
      filter = Seccomp::Filter.new(:allow)
      filter.notify(:getppid)
      filter.load!
      notifier = filter.notifier
      receiver = Thread.new do
        notifier.receive
      rescue Seccomp::ClosedFilterError
        :closed
      end
      sleep 0.05
      filter.close
      receiver.join(1) ? receiver.value : :blocked
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq(%i[ok closed])
  end

  it "honors finite timeouts with competing receivers" do
    payload, status = in_sandbox do
      filter = Seccomp::Filter.new(:allow)
      filter.notify(:getppid)
      filter.load!
      ready = Queue.new
      receivers = 2.times.map do
        Thread.new do
          ready << true
          notification = filter.notifier.receive(timeout: 0.2)
          notification&.allow(432)
          notification ? :received : :timeout
        end
      end
      2.times { ready.pop }
      sleep 0.05
      result = getppid.call
      states = receivers.map { |receiver| receiver.join(1) ? receiver.value : :blocked }
      filter.close
      [result, states.sort]
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, [432, %i[received timeout]]])
  end

  it "normalizes errno signs when denying" do
    payload, status = in_sandbox do
      result, = with_notification { |notification| notification.deny(Errno::EPERM) }
      [result, Fiddle.last_error]
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, [-1, Errno::EPERM::Errno]])
  end

  it "normalizes errno classes in direct responses" do
    payload, status = in_sandbox do
      result, = with_notification { |notification| notification.respond(error: Errno::EPERM) }
      [result, Fiddle.last_error]
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, [-1, Errno::EPERM::Errno]])
  end

  it "installs a file descriptor in the target" do
    skip "seccomp_notify_addfd unavailable" unless Seccomp.supports?(:notify_addfd)

    payload, status = in_sandbox do
      File.open("/etc/hostname") do |source|
        target_fd, installed_fd = with_notification do |notification|
          installed = notification.add_fd(source)
          notification.allow(installed)
          installed
        end
        target = IO.for_fd(target_fd, autoclose: false)
        [target_fd, installed_fd, target.read]
      end
    end

    target_fd, installed_fd, contents = Marshal.load(payload).last
    expect(status).to be_success
    expect(target_fd).to eq(installed_fd)
    expect(contents).not_to be_empty
  end
end
