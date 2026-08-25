# frozen_string_literal: true

module Seccomp
  module Action
    DATA_MASK = 0xFFFF
    ERRNO = 0x0005_0000
    TRACE = 0x7FF0_0000

    NAMES = {
      kill_process: KILL_PROCESS,
      kill_thread: KILL_THREAD,
      kill: KILL,
      trap: TRAP,
      notify: NOTIFY,
      log: LOG,
      allow: ALLOW
    }.freeze

    module_function

    def errno(value)
      ERRNO | (errno_number(value).abs & DATA_MASK)
    end

    def trace(value)
      TRACE | data(value)
    end

    def trap(value = 0)
      value = data(value)
      return TRAP if value.zero?
      raise NotSupportedError, "SCMP_ACT_TRAPX is not available" unless Seccomp.supports?(:trapx)

      TRAP | value
    end

    def resolve(value)
      return value if value.is_a?(Integer)
      return resolve_tuple(value) if value.is_a?(Array)

      NAMES.fetch(value.to_sym) { raise ArgumentError, "unknown action: #{value.inspect}" }
    end

    def describe(value)
      return "SCMP_ACT_ERRNO(#{value & DATA_MASK})" if (value & 0xFFFF_0000) == ERRNO
      return "SCMP_ACT_TRACE(#{value & DATA_MASK})" if (value & 0xFFFF_0000) == TRACE

      name = NAMES.key(value)
      name ? "SCMP_ACT_#{name.to_s.upcase}" : format("0x%08x", value)
    end

    def errno_number(value)
      return value::Errno if value.is_a?(Class) && value < SystemCallError
      return value.errno if value.is_a?(SystemCallError)

      Integer(value)
    end
    private_class_method :errno_number

    def data(value)
      number = Integer(value)
      unless (0..DATA_MASK).cover?(number)
        raise ArgumentError, "action data must be between 0 and 65535"
      end

      number
    end
    private_class_method :data

    def resolve_tuple(tuple)
      type, value = tuple
      return errno(value) if type == :errno
      return trace(value) if type == :trace
      return trap(value) if type == :trap

      raise ArgumentError, "unknown action: #{tuple.inspect}"
    end
    private_class_method :resolve_tuple
  end
end
