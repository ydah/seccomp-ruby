# frozen_string_literal: true

module Seccomp
  module Arch
    module_function

    def all
      @all ||= constants(false).grep_v(:NAMES).to_h do |name|
        [name.to_s.downcase.to_sym, const_get(name)]
      end.freeze
    end

    def native
      LowLevel.arch_native
    end

    def resolve(value)
      return value if value.is_a?(Integer)

      key = value.to_sym
      all.fetch(key) do
        token = LowLevel.arch_resolve_name(value.to_s)
        raise ArgumentError, "unknown architecture: #{value.inspect}" if token.zero?

        token
      end
    end

    def name(token)
      all.key(token) || (token == native ? all.key(native) : nil)
    end
  end
end
