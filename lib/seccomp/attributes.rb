# frozen_string_literal: true

module Seccomp
  module Attributes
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

    BOOLEAN_ATTRIBUTES = %i[no_new_privs tsync tskip log ssb raw_rc wait_killable].freeze

    def [](attribute)
      synchronize do
        rc, value = LowLevel.attr_get(@context, resolve_attribute(attribute))
        Error.check!(rc, call: "seccomp_attr_get", hint: "attribute #{attribute}")
        value
      end
    end

    def []=(attribute, value)
      synchronize do
        Error.check!(LowLevel.attr_set(@context, resolve_attribute(attribute), value),
                     call: "seccomp_attr_set", hint: "attribute #{attribute}")
      end
      value
    end

    def default_action
      self[:default_action]
    end

    def bad_arch_action
      self[:bad_arch_action]
    end

    def bad_arch_action=(value)
      self[:bad_arch_action] = Action.resolve(value)
    end

    BOOLEAN_ATTRIBUTES.each do |name|
      define_method("#{name}?") { self[name] != 0 }
      define_method("#{name}=") { |value| self[name] = value ? 1 : 0 }
    end

    def optimize
      self[:optimize]
    end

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
