# frozen_string_literal: true

module Seccomp
  # Seccomp action constants and conversions.
  module Action
    # Mask for action payload data.
    # @api private
    DATA_MASK = 0xFFFF
    # Base value for errno actions.
    # @api private
    ERRNO = 0x0005_0000
    # Base value for trace actions.
    # @api private
    TRACE = 0x7FF0_0000

    # Symbol-to-action lookup.
    # @api private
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

    # @param value [Integer, SystemCallError, Class] positive or negative errno
    # @return [Integer] SCMP_ACT_ERRNO action
    # @raise [ArgumentError] for an invalid value
    # @example `Action.errno(Errno::EPERM)`
    def errno(value)
      ERRNO | data(errno_number(value).abs)
    end

    # @param value [Integer] 16-bit trace payload
    # @return [Integer] SCMP_ACT_TRACE action
    # @raise [ArgumentError] outside 0..65535
    # @example `Action.trace(42)`
    def trace(value)
      TRACE | data(value)
    end

    # @param value [Integer] optional 16-bit trap payload
    # @return [Integer] SCMP_ACT_TRAP action
    # @raise [NotSupportedError] when parameterized traps are unavailable
    # @example `Action.trap(7)`
    def trap(value = 0)
      value = data(value)
      return TRAP if value.zero?
      raise NotSupportedError, "SCMP_ACT_TRAPX is not available" unless Seccomp.supports?(:trapx)

      TRAP | value
    end

    # @param value [Symbol, Integer, Array] action representation
    # @return [Integer] action constant
    # @raise [ArgumentError] for an unknown action
    # @example `Action.resolve([:errno, Errno::EPERM])`
    def resolve(value)
      return value if value.is_a?(Integer)
      return resolve_tuple(value) if value.is_a?(Array)
      raise ArgumentError, "unknown action: #{value.inspect}" unless value.respond_to?(:to_sym)

      NAMES.fetch(value.to_sym) { raise ArgumentError, "unknown action: #{value.inspect}" }
    end

    # @param value [Integer] action value
    # @return [String] debug representation
    # @example `Action.describe(Action.errno(1))`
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
      raise ArgumentError, "unknown action: #{tuple.inspect}" unless tuple.length == 2

      type, value = tuple
      return errno(value) if type == :errno
      return trace(value) if type == :trace
      return trap(value) if type == :trap

      raise ArgumentError, "unknown action: #{tuple.inspect}"
    end
    private_class_method :resolve_tuple
  end
end
