# frozen_string_literal: true

module Seccomp
  class Error < StandardError
    attr_reader :errno, :call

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

    def initialize(message = nil, errno: nil, call: nil)
      @errno = errno
      @call = call
      super(message)
    end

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

  class PermissionError < Error; end
  class KernelError < Error; end
  class ArchError < Error; end
  class ExistsError < Error; end
  class InvalidArgumentError < Error; end
  class NotFoundError < Error; end
  class OutOfMemoryError < Error; end
  class NotSupportedError < Error; end
  class ValueRangeError < Error; end
  class ThreadSyncError < Error; end
  class UnknownSyscallError < Error; end
  class ClosedFilterError < Error; end
  class NotificationError < Error; end
  class NotificationCanceledError < NotificationError; end
end
