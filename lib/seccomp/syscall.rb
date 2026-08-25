# frozen_string_literal: true

module Seccomp
  module Syscall
    module_function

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

    def name(number, arch: Arch.native)
      LowLevel.syscall_resolve_num_arch(Arch.resolve(arch), Integer(number))
    end
  end
end
