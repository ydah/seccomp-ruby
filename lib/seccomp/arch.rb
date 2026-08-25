# frozen_string_literal: true

module Seccomp
  # Architecture tokens and name conversion.
  module Arch
    module_function

    # @return [Hash<Symbol, Integer>] constants available in the linked header
    # @example `Arch.all[:x86_64]`
    def all
      @all ||= constants(false).grep_v(:NAMES).to_h do |name|
        [name.to_s.downcase.to_sym, const_get(name)]
      end.freeze
    end

    # @return [Integer] native runtime architecture token
    # @example `Arch.native`
    def native
      LowLevel.arch_native
    end

    # @param value [Symbol, String, Integer] architecture
    # @return [Integer] architecture token
    # @raise [ArgumentError] for an unknown name
    # @example `Arch.resolve(:x86_64)`
    def resolve(value)
      return value if value.is_a?(Integer)
      unless value.respond_to?(:to_sym)
        raise ArgumentError, "unknown architecture: #{value.inspect}"
      end

      key = value.to_sym
      all.fetch(key) do
        token = LowLevel.arch_resolve_name(value.to_s)
        raise ArgumentError, "unknown architecture: #{value.inspect}" if token.zero?

        token
      end
    end

    # @param token [Integer] architecture token
    # @return [Symbol, nil] known name
    # @example `Arch.name(Arch.native)`
    def name(token)
      all.key(token) || (token == native ? all.key(native) : nil)
    end
  end
end
