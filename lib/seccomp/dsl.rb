# frozen_string_literal: true

module Seccomp
  # Convenience methods used by {Seccomp.filter} blocks.
  module DSL
    # @param architectures [Array<Symbol, String, Integer>] architectures to add
    # @return [Filter] receiver
    # @raise [Error] if an architecture cannot be added
    # @example `arch :x86_64, :x86`
    def arch(*architectures)
      architectures.each { |architecture| add_arch(architecture) }
      self
    end

    # @param value [Boolean] no-new-privileges setting
    # @return [Filter] receiver
    # @raise [Error] if rejected
    # @example `no_new_privs true`
    def no_new_privs(value)
      self.no_new_privs = value
      self
    end

    # @param value [Boolean] thread synchronization setting
    # @return [Filter] receiver
    # @raise [Error] if rejected
    # @example `tsync true`
    def tsync(value)
      self.tsync = value
      self
    end
  end
end
