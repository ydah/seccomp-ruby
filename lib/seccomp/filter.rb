# frozen_string_literal: true

require "monitor"

module Seccomp
  class Filter
    include MonitorMixin
    include Attributes

    def initialize(default_action = :kill_process)
      super()
      @default_action = Action.resolve(default_action)
      @context = LowLevel.init(@default_action)
    end

    def self.open(default_action = :kill_process)
      filter = new(default_action)
      return filter unless block_given?

      begin
        yield filter
      ensure
        filter.close
      end
    end

    def close
      synchronize { LowLevel.release(@context) }
    end

    def closed?
      synchronize { LowLevel.closed?(@context) }
    end

    def reset(default_action = nil)
      synchronize do
        action = default_action ? Action.resolve(default_action) : @default_action
        Error.check!(LowLevel.reset(@context, action), call: "seccomp_reset")
        @default_action = action
      end
      self
    end

    def merge!(other)
      raise ArgumentError, "cannot merge a filter into itself" if equal?(other)

      synchronize do
        other.synchronize do
          Error.check!(LowLevel.merge(@context, other.__send__(:context)),
                       call: "seccomp_merge", hint: "filters must have disjoint architectures")
        end
      end
      self
    end

    def add_arch(arch)
      change_arch(:arch_add, arch)
    end

    def remove_arch(arch)
      change_arch(:arch_remove, arch)
    end

    def arch?(arch)
      synchronize do
        result = LowLevel.arch_exist(@context, Arch.resolve(arch))
        return true if result.zero?
        return false if result == -Errno::EEXIST::Errno

        Error.check!(result, call: "seccomp_arch_exist", hint: "architecture #{arch}")
      end
    end

    def archs
      Arch.all.keys.select { |arch| arch != :native && arch?(arch) }
    end

    protected

    attr_reader :context

    private

    def change_arch(operation, arch)
      synchronize do
        Error.check!(LowLevel.public_send(operation, @context, Arch.resolve(arch)),
                     call: "seccomp_#{operation}", hint: "architecture #{arch}")
      end
      self
    end
  end
end
