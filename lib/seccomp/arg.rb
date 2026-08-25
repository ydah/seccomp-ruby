# frozen_string_literal: true

module Seccomp
  class ArgCmp
    MAX_DATUM = (1 << 64) - 1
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

    def initialize(arg:, op:, datum_a:, datum_b: 0, width: 64)
      raise ArgumentError, "arg must be between 0 and 5" unless (0..5).cover?(arg)
      raise ArgumentError, "width must be 32 or 64" unless [32, 64].include?(width)

      @arg = arg
      @op = OPERATORS.fetch(op.to_sym) { raise ArgumentError, "unknown comparison: #{op.inspect}" }
      @datum_a = datum(datum_a, width)
      @datum_b = datum(datum_b, width)
    end

    def to_a
      [arg, op, datum_a, datum_b]
    end

    private

    def datum(value, width)
      value = Integer(value)
      raise ArgumentError, "datum must be between 0 and 2**64-1" unless (0..MAX_DATUM).cover?(value)

      width == 32 ? value & 0xFFFF_FFFF : value
    end
  end

  module Arg
    class Reference
      def initialize(index)
        raise ArgumentError, "arg must be between 0 and 5" unless (0..5).cover?(index)

        @index = index
      end

      %i[ne lt le eq ge gt].each do |operator|
        define_method(operator) do |value, width: 64|
          ArgCmp.new(arg: @index, op: operator, datum_a: value, width: width)
        end
      end

      alias == eq

      def masked_eq(mask:, value:, width: 64)
        ArgCmp.new(arg: @index, op: :masked_eq, datum_a: mask, datum_b: value, width: width)
      end
    end

    module DSL
      def arg(index)
        Reference.new(index)
      end
    end
  end
end
