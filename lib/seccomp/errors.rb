# frozen_string_literal: true

module Seccomp
  # Base error carrying the libseccomp errno and C call name.
  class Error < StandardError
    attr_reader :errno, :call

    # errno-to-exception lookup.
    # @api private
    ERRORS = {
      Errno::EACCES::Errno => :PermissionError,
      Errno::ECANCELED::Errno => :KernelError,
      Errno::EDOM::Errno => :ArchError,
      Errno::EEXIST::Errno => :ExistsError,
      Errno::EINVAL::Errno => :InvalidArgumentError,
      Errno::ENOENT::Errno => :NotFoundError,
      Errno::ENOMEM::Errno => :OutOfMemoryError,
      Errno::EOPNOTSUPP::Errno => :NotSupportedError,
      Errno::ERANGE::Errno => :ValueRangeError,
      Errno::ESRCH::Errno => :ThreadSyncError
    }.freeze

    # @param message [String, nil] error message
    # @param errno [Integer, nil] positive errno
    # @param call [String, nil] C function name
    # @return [void]
    # @example `Error.new("failed", errno: 22, call: "seccomp_init")`
    def initialize(message = nil, errno: nil, call: nil)
      @errno = errno
      @call = call
      super(message)
    end

    # @param result [Integer] libseccomp return code
    # @param call [String] C function name
    # @param hint [String, nil] contextual hint
    # @return [Integer] nonnegative result
    # @raise [Error] for a negative result
    # @example `Error.check!(0, call: "seccomp_load")`
    def self.check!(result, call:, hint: nil)
      return result unless result.negative?

      errno = -result
      name = Errno.constants.find do |constant|
        error_class = Errno.const_get(constant)
        error_class.is_a?(Class) && error_class < SystemCallError && errno == error_class::Errno
      end
      klass = Seccomp.const_get(ERRORS.fetch(errno, :Error))
      message = "#{call} failed: #{name || "errno #{errno}"}"
      message += " (#{hint})" if hint
      raise klass.new(message, errno: errno, call: call)
    end
  end

  # Operation was not permitted by libseccomp.
  class PermissionError < Error; end
  # Kernel-side filter generation or loading failed.
  class KernelError < Error; end
  # Architecture or ABI is invalid for the operation.
  class ArchError < Error; end
  # Architecture or rule already exists.
  class ExistsError < Error; end
  # An argument was rejected by libseccomp.
  class InvalidArgumentError < Error; end
  # Requested object was not found.
  class NotFoundError < Error; end
  # Native allocation failed.
  class OutOfMemoryError < Error; end
  # Linked libseccomp or kernel lacks the feature.
  class NotSupportedError < Error; end
  # A value is outside the supported range.
  class ValueRangeError < Error; end
  # Thread synchronization failed.
  class ThreadSyncError < Error; end
  # Syscall name could not be resolved.
  class UnknownSyscallError < Error; end
  # A released filter was accessed.
  class ClosedFilterError < Error; end
  # Base user-notification error.
  class NotificationError < Error; end
  # Notification target exited before a response.
  class NotificationCanceledError < NotificationError; end
end
