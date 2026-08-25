# frozen_string_literal: true

module Seccomp
  # Immutable syscall argument comparison.
  class ArgCmp
    # Largest accepted unsigned syscall datum.
    # @api private
    MAX_DATUM = (1 << 64) - 1
    # Symbol-to-C-operator lookup.
    # @api private
    OPERATORS = {
      ne: Compare::NE,
      lt: Compare::LT,
      le: Compare::LE,
      eq: Compare::EQ,
      ge: Compare::GE,
      gt: Compare::GT,
      masked_eq: Compare::MASKED_EQ
    }.freeze

    attr_reader :arg, :op, :datum_a, :datum_b

    # @param arg [Integer] argument index from 0 through 5
    # @param op [Symbol] comparison operator
    # @param datum_a [Integer] first comparison datum
    # @param datum_b [Integer] second datum for masked equality
    # @param width [Integer] 32 or 64
    # @return [void]
    # @raise [ArgumentError] for invalid input
    # @example `ArgCmp.new(arg: 0, op: :eq, datum_a: 2)`
    def initialize(arg:, op:, datum_a:, datum_b: 0, width: 64)
      unless arg.is_a?(Integer) && (0..5).cover?(arg)
        raise ArgumentError, "arg must be an Integer between 0 and 5"
      end
      raise ArgumentError, "width must be 32 or 64" unless [32, 64].include?(width)

      @arg = arg
      operator = op.to_sym if op.respond_to?(:to_sym)
      @op = OPERATORS.fetch(operator) { raise ArgumentError, "unknown comparison: #{op.inspect}" }
      @datum_a = datum(datum_a, width)
      @datum_b = datum(datum_b, width)
    end

    # @return [Array<Integer>] low-level comparison tuple
    # @example `comparison.to_a`
    def to_a
      [arg, op, datum_a, datum_b]
    end

    private

    def datum(value, width)
      raise ArgumentError, "datum must be an Integer" unless value.is_a?(Integer)
      raise ArgumentError, "datum must be between 0 and 2**64-1" unless (0..MAX_DATUM).cover?(value)

      width == 32 ? value & 0xFFFF_FFFF : value
    end
  end

  # Argument comparison DSL.
  module Arg
    # Builder bound to one syscall argument index.
    class Reference
      # @param index [Integer] argument index from 0 through 5
      # @return [void]
      # @raise [ArgumentError] outside 0..5
      # @example `Reference.new(0)`
      def initialize(index)
        unless index.is_a?(Integer) && (0..5).cover?(index)
          raise ArgumentError, "arg must be an Integer between 0 and 5"
        end

        @index = index
      end

      %i[ne lt le eq ge gt].each do |operator|
        define_method(operator) do |value, width: 64|
          ArgCmp.new(arg: @index, op: operator, datum_a: value, width: width)
        end
      end

      alias == eq

      # Build a masked equality comparison.
      # @param mask [Integer] bit mask
      # @param value [Integer] expected masked value
      # @param width [Integer] 32 or 64
      # @return [ArgCmp]
      # @raise [ArgumentError] for invalid data
      # @example `reference.masked_eq(mask: 0xff, value: 1)`
      def masked_eq(mask:, value:, width: 64)
        ArgCmp.new(arg: @index, op: :masked_eq, datum_a: mask, datum_b: value, width: width)
      end
    end

    # Adds {#arg} to filter and DSL contexts.
    module DSL
      # @param index [Integer] argument index
      # @return [Reference] comparison builder
      # @raise [ArgumentError] outside 0..5
      # @example `arg(0).eq(2)`
      def arg(index)
        Reference.new(index)
      end
    end
  end
end
