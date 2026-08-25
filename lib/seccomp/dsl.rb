# frozen_string_literal: true

module Seccomp
  module DSL
    def arch(*architectures)
      architectures.each { |architecture| add_arch(architecture) }
      self
    end

    def no_new_privs(value)
      self.no_new_privs = value
      self
    end

    def tsync(value)
      self.tsync = value
      self
    end
  end
end
