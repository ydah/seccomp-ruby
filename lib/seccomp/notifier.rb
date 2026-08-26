# frozen_string_literal: true

require "io/wait"

module Seccomp
  # Receives and responds to seccomp user notifications.
  class Notifier
    include Enumerable

    # @param filter [Filter] loaded owner filter
    # @param fd [Integer] notification listener descriptor
    # @return [void]
    # @example `Notifier.new(filter, fd)`
    def initialize(filter, fd)
      @filter = filter
      @fd = fd
      @io = IO.for_fd(fd, autoclose: false)
    end

    # @param timeout [Numeric, nil] seconds to wait
    # @return [Notification, nil] request or nil on timeout
    # @raise [NotificationCanceledError] if the target exits
    # @example `notifier.receive(timeout: 1)`
    def receive(timeout: nil)
      ensure_open!
      return nil unless @io.wait_readable(timeout)

      result, data = LowLevel.notify_receive(@fd)
      if [-Errno::ENOENT::Errno, -Errno::ECANCELED::Errno].include?(result)
        raise NotificationCanceledError.new(
          "seccomp_notify_receive failed: notification was canceled",
          errno: -result, call: "seccomp_notify_receive"
        )
      end

      Error.check!(result, call: "seccomp_notify_receive")
      Notification.new(self, data)
    end

    # @yield [Notification] each request
    # @return [Enumerator, Notifier] enumerator or receiver
    # @raise [Error] if receiving fails
    # @example `notifier.each { |notification| notification.continue! }`
    def each
      return enum_for(__method__) unless block_given?

      loop do
        yield receive
      rescue NotificationCanceledError
        next
      end
    end

    # @param id [Integer] notification ID
    # @param val [Integer] syscall return value
    # @param error [Integer] kernel-style negative errno
    # @param flags [Integer] response flags
    # @return [nil]
    # @raise [Error] if responding fails
    # @example `notifier.respond(id: id, val: 0)`
    def respond(id:, val: 0, error: 0, flags: 0)
      ensure_open!
      Error.check!(LowLevel.notify_respond(@fd, id, val, error, flags),
                   call: "seccomp_notify_respond")
      nil
    end

    # @param id [Integer] notification ID
    # @return [Boolean] whether still valid
    # @raise [Error] if validation fails
    # @example `notifier.id_valid?(id)`
    def id_valid?(id)
      ensure_open!
      result = LowLevel.notify_id_valid(@fd, id)
      return true if result.zero?
      return false if [-Errno::ENOENT::Errno, -Errno::EINVAL::Errno].include?(result)

      Error.check!(result, call: "seccomp_notify_id_valid")
    end

    # @param id [Integer] notification ID
    # @param source_fd [Integer] local descriptor
    # @param flags [Integer] addfd flags
    # @param newfd [Integer] requested target descriptor
    # @param newfd_flags [Integer] target descriptor flags
    # @return [Integer] installed descriptor
    # @raise [NotSupportedError] when unavailable
    # @example `notifier.add_fd(id: id, source_fd: file.fileno)`
    def add_fd(id:, source_fd:, flags: 0, newfd: 0, newfd_flags: 0)
      ensure_open!
      result = LowLevel.notify_addfd(@fd, id, flags, source_fd, newfd, newfd_flags)
      Error.check!(result, call: "seccomp_notify_addfd")
    end

    # @return [nil]
    # @example `notifier.close`
    def close
      @filter.close
    end

    # @return [Boolean] whether the owner filter is closed
    # @example `notifier.closed?`
    def closed?
      @filter.closed?
    end

    private

    def ensure_open!
      raise ClosedFilterError, "notification filter is closed" if closed?
    end
  end
end
