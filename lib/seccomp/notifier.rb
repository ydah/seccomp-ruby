# frozen_string_literal: true

require "io/wait"

module Seccomp
  class Notifier
    include Enumerable

    def initialize(filter, fd)
      @filter = filter
      @fd = fd
      @io = IO.for_fd(fd, autoclose: false)
    end

    def receive(timeout: nil)
      return nil unless @io.wait_readable(timeout)

      result, data = LowLevel.notify_receive(@fd)
      if result == -Errno::ENOENT::Errno
        raise NotificationCanceledError, "notification target exited"
      end

      Error.check!(result, call: "seccomp_notify_receive")
      Notification.new(self, data)
    end

    def each
      return enum_for(__method__) unless block_given?

      loop do
        yield receive
      rescue NotificationCanceledError
        next
      end
    end

    def respond(id:, val: 0, error: 0, flags: 0)
      Error.check!(LowLevel.notify_respond(@fd, id, val, error, flags),
                   call: "seccomp_notify_respond")
      nil
    end

    def id_valid?(id)
      result = LowLevel.notify_id_valid(@fd, id)
      return true if result.zero?
      return false if [-Errno::ENOENT::Errno, -Errno::EINVAL::Errno].include?(result)

      Error.check!(result, call: "seccomp_notify_id_valid")
    end

    def add_fd(id:, source_fd:, flags: 0, newfd: 0, newfd_flags: 0)
      result = LowLevel.notify_addfd(@fd, id, flags, source_fd, newfd, newfd_flags)
      Error.check!(result, call: "seccomp_notify_addfd")
    end

    def close
      @filter.close
    end

    def closed?
      @filter.closed?
    end
  end
end
