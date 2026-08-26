# frozen_string_literal: true

module Seccomp
  # One immutable user-notification request.
  class Notification
    # Fields copied from the kernel notification request.
    # @api private
    ATTRIBUTES = %i[id pid flags syscall arch instruction_pointer args].freeze
    attr_reader :id, :pid, :flags, :syscall, :arch, :instruction_pointer, :args

    # @param notifier [Notifier] response channel
    # @param data [Hash] low-level request fields
    # @return [void]
    # @example `Notification.new(notifier, data)`
    def initialize(notifier, data)
      @notifier = notifier
      ATTRIBUTES.each { |attribute| instance_variable_set("@#{attribute}", data.fetch(attribute)) }
      @args.freeze
    end

    # @return [Boolean] whether the kernel still recognizes the request
    # @raise [Error] if validation fails
    # @example `notification.valid?`
    def valid?
      @notifier.id_valid?(id)
    end

    # @param val [Integer] syscall return value
    # @param error [Integer, SystemCallError, Class] positive or negative errno
    # @param flags [Integer] response flags
    # @return [nil]
    # @raise [Error] if responding fails
    # @example `notification.respond(val: 3)`
    def respond(val: 0, error: 0, flags: 0)
      error = -errno_number(error).abs unless error.is_a?(Integer) && error.zero?
      @notifier.respond(id: id, val: val, error: error, flags: flags)
    end

    # @param value [Integer] syscall return value
    # @return [nil]
    # @raise [Error] if responding fails
    # @example `notification.allow(0)`
    def allow(value = 0)
      respond(val: value)
    end

    # @param errno [Integer, SystemCallError, Class] positive errno
    # @return [nil]
    # @raise [Error] if responding fails
    # @raise [ArgumentError] for an invalid errno
    # @example `notification.deny(Errno::EPERM)`
    def deny(errno)
      number = errno_number(errno)
      raise ArgumentError, "errno must not be zero" if number.zero?

      respond(error: -number.abs)
    end

    # @return [nil]
    # @raise [Error] if responding fails
    # @example `notification.continue!`
    def continue!
      respond(flags: LowLevel::USER_NOTIF_FLAG_CONTINUE)
    end

    # @param io [IO] descriptor to install
    # @param flags [Integer] addfd flags
    # @param newfd [Integer] requested target descriptor
    # @param newfd_flags [Integer] target descriptor flags
    # @return [Integer] installed descriptor
    # @raise [NotSupportedError] when unavailable
    # @example `notification.add_fd(file)`
    def add_fd(io, flags: 0, newfd: 0, newfd_flags: 0)
      @notifier.add_fd(id: id, source_fd: io.fileno, flags: flags,
                       newfd: newfd, newfd_flags: newfd_flags)
    end

    private

    def errno_number(value)
      number = if value.is_a?(Class) && value < SystemCallError
                 value.const_get(:Errno, false) if value.const_defined?(:Errno, false)
               elsif value.is_a?(SystemCallError)
                 value.errno
               else
                 value
               end
      unless number.is_a?(Integer)
        raise ArgumentError, "errno must be an Integer or system error with an errno"
      end

      number
    end
  end
end
