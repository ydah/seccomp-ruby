# frozen_string_literal: true

require "monitor"

module Seccomp
  class Filter
    include MonitorMixin
    include Attributes
    include Arg::DSL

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

    def add_rule(action, syscall, *comparisons)
      add_rule_with(:rule_add_array, action, syscall, comparisons)
    end

    def add_rule_exact(action, syscall, *comparisons)
      add_rule_with(:rule_add_exact_array, action, syscall, comparisons)
    end

    def allow(syscall, *comparisons)
      add_rule(:allow, syscall, *comparisons)
    end

    def deny(syscall, *comparisons, errno: Errno::EPERM)
      add_rule(Action.errno(errno), syscall, *comparisons)
    end

    def kill(syscall, *comparisons)
      add_rule(:kill_process, syscall, *comparisons)
    end

    def log(syscall, *comparisons)
      add_rule(:log, syscall, *comparisons)
    end

    def notify(syscall, *comparisons)
      add_rule(:notify, syscall, *comparisons)
    end

    def trap(syscall, *comparisons)
      add_rule(:trap, syscall, *comparisons)
    end

    def trace(syscall, value, *comparisons)
      add_rule(Action.trace(value), syscall, *comparisons)
    end

    def priority(syscall, value)
      synchronize do
        Error.check!(LowLevel.syscall_priority(@context, Syscall.number(syscall), value),
                     call: "seccomp_syscall_priority", hint: "syscall #{syscall}")
      end
      self
    end

    def export_pfc(io)
      export_to(:export_pfc, io)
    end

    def export_bpf(io)
      export_to(:export_bpf, io)
    end

    def to_pfc
      export_string(:export_pfc)
    end

    def to_bpf
      if Seccomp.supports?(:bpf_mem)
        synchronize do
          rc, result = LowLevel.export_bpf_mem(@context)
          Error.check!(rc, call: "seccomp_export_bpf_mem")
          result
        end
      else
        export_string(:export_bpf, binmode: true)
      end
    end

    def precompute
      raise NotSupportedError, "precompute unavailable" unless Seccomp.supports?(:precompute)

      synchronize do
        Error.check!(LowLevel.precompute(@context), call: "seccomp_precompute")
      end
      self
    end

    protected

    attr_reader :context

    private

    def add_rule_with(operation, action, syscall, comparisons)
      encoded = comparisons.map do |comparison|
        raise TypeError, "comparison must be a Seccomp::ArgCmp" unless comparison.is_a?(ArgCmp)

        comparison.to_a
      end
      synchronize do
        Error.check!(LowLevel.public_send(operation, @context, Action.resolve(action),
                                          Syscall.number(syscall), encoded),
                     call: "seccomp_#{operation}", hint: "syscall #{syscall}")
      end
      self
    end

    def export_to(operation, io)
      fd = io.fileno
      synchronize do
        Error.check!(LowLevel.public_send(operation, @context, fd),
                     call: "seccomp_#{operation}")
      end
      io.flush
      nil
    end

    def export_string(operation, binmode: false)
      require "tempfile"
      Tempfile.create("seccomp") do |file|
        file.binmode if binmode
        export_to(operation, file)
        file.rewind
        return file.read
      end
    end

    def change_arch(operation, arch)
      synchronize do
        Error.check!(LowLevel.public_send(operation, @context, Arch.resolve(arch)),
                     call: "seccomp_#{operation}", hint: "architecture #{arch}")
      end
      self
    end
  end
end
