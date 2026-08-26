# frozen_string_literal: true

require "io/wait"

module Seccomp
  # Receives and responds to seccomp user notifications.
  class Notifier
    include Enumerable

    # ponytail: bounded polling avoids a native wakeup channel; replace only if idle cost matters.
    CLOSE_POLL_INTERVAL = 0.1
    private_constant :CLOSE_POLL_INTERVAL

    # @param filter [Filter] loaded owner filter
    # @param fd [Integer] notification listener descriptor
    # @return [void]
    # @example `Notifier.new(filter, fd)`
    def initialize(filter, fd)
      @filter = filter
      @fd = fd
      @io = IO.for_fd(fd, autoclose: false)
      @receive_lock = filter.__send__(:notification_receive_lock)
    end

    # @param timeout [Numeric, nil] nonnegative finite real seconds to wait
    # @return [Notification, nil] request or nil on timeout
    # @raise [TypeError, ArgumentError, RangeError] if timeout is invalid
    # @raise [ClosedFilterError] if the owning filter closes
    # @raise [NotificationCanceledError] if the target exits
    # @example `notifier.receive(timeout: 1)`
    def receive(timeout: nil)
      validate_timeout!(timeout)
      deadline = monotonic_time + timeout if timeout
      acquired = acquire_receive_lock(deadline)
      return nil unless acquired

      receive_locked(remaining_timeout(deadline))
    ensure
      @receive_lock.unlock if acquired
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
      check_notification_result!(LowLevel.notify_respond(@fd, id, val, error, flags),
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

      ensure_open!
      return false if [-Errno::ENOENT::Errno, -Errno::EINVAL::Errno].include?(result)

      check_notification_result!(result, call: "seccomp_notify_id_valid")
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
      check_notification_result!(result, call: "seccomp_notify_addfd")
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

    def receive_locked(timeout)
      return nil unless wait_readable(timeout)

      ensure_open!

      result, data = LowLevel.notify_receive(@fd)
      if [-Errno::ENOENT::Errno, -Errno::ECANCELED::Errno].include?(result)
        ensure_open!
        raise NotificationCanceledError.new(
          "seccomp_notify_receive failed: notification was canceled",
          errno: -result, call: "seccomp_notify_receive"
        )
      end

      check_notification_result!(result, call: "seccomp_notify_receive")
      Notification.new(self, data)
    end

    def acquire_receive_lock(deadline)
      return @receive_lock.lock unless deadline

      loop do
        return true if @receive_lock.try_lock

        remaining = deadline - monotonic_time
        return false if remaining <= 0

        sleep([remaining, CLOSE_POLL_INTERVAL].min)
      end
    end

    def remaining_timeout(deadline)
      deadline && [deadline - monotonic_time, 0].max
    end

    def monotonic_time = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    def validate_timeout!(timeout)
      return if timeout.nil?
      unless timeout.is_a?(Numeric) && timeout.real?
        raise TypeError, "timeout must be a real Numeric or nil"
      end
      raise ArgumentError, "time interval must not be negative" if timeout.negative?
      raise RangeError, "time interval must be finite" unless timeout.finite?
    end

    def check_notification_result!(result, call:)
      ensure_open! if result.negative?
      Error.check!(result, call: call)
    end

    def wait_readable(timeout)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout if timeout
      remaining = timeout
      loop do
        ensure_open!
        return true if @io.wait_readable(poll_timeout(remaining))

        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC) if deadline
        return false if remaining && remaining <= 0
      end
    rescue Errno::EBADF
      ensure_open!
      raise
    end

    def poll_timeout(remaining)
      [remaining || CLOSE_POLL_INTERVAL, CLOSE_POLL_INTERVAL].min
    end

    def ensure_open!
      raise ClosedFilterError, "notification filter is closed" if closed?
    end
  end
end
