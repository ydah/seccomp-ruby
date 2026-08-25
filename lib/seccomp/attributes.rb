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
    # Minimum runtime API level for newer attributes.
    # @api private
    ATTRIBUTE_API_LEVELS = {
      FilterAttr::CTL_TSYNC => 2,
      FilterAttr::CTL_LOG => 3,
      FilterAttr::CTL_SSB => 4,
      (FilterAttr::CTL_WAITKILL if FilterAttr.const_defined?(:CTL_WAITKILL)) => 7
    }.compact.freeze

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
        resolved = resolve_attribute(attribute)
        value = Action.resolve(value) if resolved == FilterAttr::ACT_BADARCH
        if resolved == FilterAttr::CTL_TSYNC && value.is_a?(Integer) && !value.zero?
          ensure_notification_tsync_supported!(tsync: true)
        end

        Error.check!(LowLevel.attr_set(@context, resolved, value),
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
      self[:bad_arch_action] = value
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
      resolved = if attribute.is_a?(Integer)
                   attribute
                 elsif attribute.respond_to?(:to_sym)
                   ATTRIBUTE_NAMES.fetch(attribute.to_sym) do
                     message = "filter attribute is not available: #{attribute.inspect}"
                     raise NotSupportedError, message
                   end
                 else
                   raise ArgumentError, "unknown filter attribute: #{attribute.inspect}"
                 end
      required = ATTRIBUTE_API_LEVELS[resolved]
      return resolved unless required
      return resolved if Seccomp.api_level >= required

      raise NotSupportedError, "filter attribute requires libseccomp API level #{required}"
    end
  end
end
