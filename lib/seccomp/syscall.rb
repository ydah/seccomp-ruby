# frozen_string_literal: true

module Seccomp
  # Syscall name and number resolution.
  module Syscall
    module_function

    # @param value [Symbol, String, Integer] syscall
    # @param arch [Symbol, String, Integer, nil] target architecture
    # @param rewrite [Boolean] rewrite multiplexed syscalls
    # @return [Integer] syscall number
    # @raise [UnknownSyscallError] for an unknown name
    # @example `Syscall.number(:write, arch: :x86_64)`
    def number(value, arch: nil, rewrite: false)
      return value if value.is_a?(Integer)

      name = value.to_s
      result = if arch
                 token = Arch.resolve(arch)
                 if rewrite
                   LowLevel.syscall_resolve_name_rewrite(token, name)
                 else
                   LowLevel.syscall_resolve_name_arch(token, name)
                 end
               else
                 LowLevel.syscall_resolve_name(name)
               end
      return result unless result == LowLevel::NR_SCMP_ERROR

      raise UnknownSyscallError, "unknown syscall: #{value.inspect}"
    end

    # @param number [Integer] syscall number
    # @param arch [Symbol, String, Integer] target architecture
    # @return [String, nil] syscall name
    # @raise [ArgumentError] unless number is an Integer
    # @example `Syscall.name(1, arch: :x86_64)`
    def name(number, arch: Arch.native)
      raise ArgumentError, "syscall number must be an Integer" unless number.is_a?(Integer)

      LowLevel.syscall_resolve_num_arch(Arch.resolve(arch), number)
    end
  end
end
