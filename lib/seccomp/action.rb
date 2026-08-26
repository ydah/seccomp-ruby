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
    # Mask selecting an action without its payload.
    # @api private
    ACTION_MASK = 0xFFFF_0000
    # Minimum runtime API level for newer actions.
    # @api private
    API_LEVELS = {
      KILL_PROCESS => 3,
      LOG => 3,
      NOTIFY => 5
    }.freeze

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
      number = errno_number(value)
      raise ArgumentError, "errno must not be zero" if number.zero?

      ERRNO | data(number.abs)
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
    # @raise [NotSupportedError] when the runtime API level is too low
    # @example `Action.resolve([:errno, Errno::EPERM])`
    def resolve(value)
      action = if value.is_a?(Integer)
                 value
               elsif value.is_a?(Array)
                 resolve_tuple(value)
               else
                 unless value.respond_to?(:to_sym)
                   raise ArgumentError, "unknown action: #{value.inspect}"
                 end

                 NAMES.fetch(value.to_sym) do
                   raise ArgumentError, "unknown action: #{value.inspect}"
                 end
               end
      ensure_supported!(action)
      action
    end

    def ensure_supported!(action)
      if (action & ACTION_MASK) == TRAP && action.anybits?(DATA_MASK) && !Seccomp.supports?(:trapx)
        raise NotSupportedError, "SCMP_ACT_TRAPX is not available"
      end

      required = API_LEVELS.fetch(action & ACTION_MASK, 1)
      return if required == 1 || Seccomp.api_level >= required

      raise NotSupportedError, "action requires libseccomp API level #{required}"
    end
    private_class_method :ensure_supported!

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
    private_class_method :errno_number

    def data(value)
      unless value.is_a?(Integer) && (0..DATA_MASK).cover?(value)
        raise ArgumentError, "action data must be between 0 and 65535"
      end

      value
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
