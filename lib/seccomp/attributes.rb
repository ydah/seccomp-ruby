# frozen_string_literal: true

module Seccomp
  # Named accessors for libseccomp filter attributes.
  module Attributes
    # Symbol-to-C-attribute lookup.
    # @api private
    ATTRIBUTE_NAMES = {
      default_action: FilterAttr::ACT_DEFAULT,
      bad_arch_action: FilterAttr::ACT_BADARCH,
      no_new_privs: FilterAttr::CTL_NNP,
      tsync: FilterAttr::CTL_TSYNC,
      tskip: FilterAttr::API_TSKIP,
      log: FilterAttr::CTL_LOG,
      ssb: FilterAttr::CTL_SSB,
      optimize: FilterAttr.const_defined?(:CTL_OPTIMIZE) ? FilterAttr::CTL_OPTIMIZE : nil,
      raw_rc: FilterAttr.const_defined?(:API_SYSRAWRC) ? FilterAttr::API_SYSRAWRC : nil,
      wait_killable: FilterAttr.const_defined?(:CTL_WAITKILL) ? FilterAttr::CTL_WAITKILL : nil
    }.compact.freeze

    # Attributes exposed as predicate accessors.
    # @api private
    BOOLEAN_ATTRIBUTES = %i[no_new_privs tsync tskip log ssb raw_rc wait_killable].freeze

    # @param attribute [Symbol, Integer] attribute name or enum value
    # @return [Integer] raw attribute value
    # @raise [Error] if the attribute cannot be read
    # @example `filter[:optimize]`
    def [](attribute)
      synchronize do
        rc, value = LowLevel.attr_get(@context, resolve_attribute(attribute))
        Error.check!(rc, call: "seccomp_attr_get", hint: "attribute #{attribute}")
        value
      end
    end

    # @param attribute [Symbol, Integer] attribute name or enum value
    # @param value [Integer] raw attribute value
    # @return [Integer] assigned value
    # @raise [Error] if the attribute cannot be set
    # @example `filter[:optimize] = 2`
    def []=(attribute, value)
      synchronize do
        Error.check!(LowLevel.attr_set(@context, resolve_attribute(attribute), value),
                     call: "seccomp_attr_set", hint: "attribute #{attribute}")
      end
      value
    end

    # @return [Integer] default action
    # @example `filter.default_action`
    def default_action
      self[:default_action]
    end

    # @return [Integer] action for unsupported architectures
    # @example `filter.bad_arch_action`
    def bad_arch_action
      self[:bad_arch_action]
    end

    # @param value [Symbol, Integer] action
    # @return [Integer] assigned action
    # @raise [Error] if rejected
    # @example `filter.bad_arch_action = :kill_process`
    def bad_arch_action=(value)
      self[:bad_arch_action] = Action.resolve(value)
    end

    BOOLEAN_ATTRIBUTES.each do |name|
      define_method("#{name}?") { self[name] != 0 }
      define_method("#{name}=") do |value|
        enabled = !!value
        self[name] = enabled ? 1 : 0
        enabled
      end
    end

    # @return [Integer] optimization level
    # @example `filter.optimize`
    def optimize
      self[:optimize]
    end

    # @param value [Integer] optimization level
    # @return [Integer] assigned level
    # @raise [Error] if rejected
    # @example `filter.optimize = 2`
    def optimize=(value)
      self[:optimize] = value
    end

    private

    def resolve_attribute(attribute)
      return attribute if attribute.is_a?(Integer)

      ATTRIBUTE_NAMES.fetch(attribute.to_sym) do
        raise NotSupportedError, "filter attribute is not available: #{attribute.inspect}"
      end
    end
  end
end
