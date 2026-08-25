# frozen_string_literal: true

module Seccomp
  # Thin C-compatible API. Methods return negative errno values unless documented otherwise.
  module LowLevel
    # Opaque native filter context.
    # rubocop:disable-next Lint/EmptyClass -- the C extension supplies its implementation.
    class Context; end

    # @!method self.version
    #   @return [Array<Integer>] major, minor, and micro version
    #   @example `LowLevel.version #=> [2, 6, 1]`
    # @!method self.api_get
    #   @return [Integer] runtime API level
    #   @example `LowLevel.api_get`
    # @!method self.api_set(level)
    #   @param level [Integer]
    #   @return [Integer] raw return code
    #   @raise [RangeError] for an invalid integer
    #   @example `LowLevel.api_set(6)`
    # @!method self.supports?(feature)
    #   @param feature [Symbol]
    #   @return [Boolean]
    #   @example `LowLevel.supports?(:notify)`
    # @!method self.init(action)
    #   @param action [Integer]
    #   @return [Context]
    #   @raise [OutOfMemoryError] if allocation fails
    #   @example `LowLevel.init(Action::ALLOW)`
    # @!method self.release(context)
    #   @param context [Context]
    #   @return [nil]
    #   @example `LowLevel.release(context)`
    # @!method self.closed?(context)
    #   @param context [Context]
    #   @return [Boolean]
    #   @example `LowLevel.closed?(context)`
    # @!method self.reset(context, action)
    #   @param context [Context]
    #   @param action [Integer]
    #   @return [Integer] raw return code
    #   @raise [ClosedFilterError] if released
    #   @example `LowLevel.reset(context, Action::ALLOW)`
    # @!method self.merge(destination, source)
    #   @param destination [Context]
    #   @param source [Context]
    #   @return [Integer] raw return code
    #   @raise [ClosedFilterError] if either context is released
    #   @example `LowLevel.merge(destination, source)`
    # @!method self.attr_get(context, attribute)
    #   @param context [Context]
    #   @param attribute [Integer]
    #   @return [Array(Integer, Integer)] raw return code and value
    #   @raise [ClosedFilterError] if released
    #   @example `LowLevel.attr_get(context, FilterAttr::CTL_NNP)`
    # @!method self.attr_set(context, attribute, value)
    #   @param context [Context]
    #   @param attribute [Integer]
    #   @param value [Integer]
    #   @return [Integer] raw return code
    #   @raise [ClosedFilterError] if released
    #   @example `LowLevel.attr_set(context, FilterAttr::CTL_NNP, 1)`
    # @!method self.arch_add(context, arch)
    #   @param context [Context]
    #   @param arch [Integer]
    #   @return [Integer] raw return code
    #   @raise [ClosedFilterError] if released
    #   @example `LowLevel.arch_add(context, Arch::X86)`
    # @!method self.arch_remove(context, arch)
    #   @param context [Context]
    #   @param arch [Integer]
    #   @return [Integer] raw return code
    #   @raise [ClosedFilterError] if released
    #   @example `LowLevel.arch_remove(context, Arch::X86)`
    # @!method self.arch_exist(context, arch)
    #   @param context [Context]
    #   @param arch [Integer]
    #   @return [Integer] raw return code
    #   @raise [ClosedFilterError] if released
    #   @example `LowLevel.arch_exist(context, Arch::X86)`
    # @!method self.arch_resolve_name(name)
    #   @param name [String]
    #   @return [Integer] architecture token, or zero
    #   @example `LowLevel.arch_resolve_name("x86_64")`
    # @!method self.arch_native
    #   @return [Integer] native architecture token
    #   @example `LowLevel.arch_native`
    # @!method self.syscall_resolve_name(name)
    #   @param name [String]
    #   @return [Integer] syscall number
    #   @example `LowLevel.syscall_resolve_name("write")`
    # @!method self.syscall_resolve_name_arch(arch, name)
    #   @param arch [Integer]
    #   @param name [String]
    #   @return [Integer] syscall number
    #   @example `LowLevel.syscall_resolve_name_arch(Arch::X86, "write")`
    # @!method self.syscall_resolve_name_rewrite(arch, name)
    #   @param arch [Integer]
    #   @param name [String]
    #   @return [Integer] rewritten syscall number
    #   @example `LowLevel.syscall_resolve_name_rewrite(Arch::X86, "socket")`
    # @!method self.syscall_resolve_num_arch(arch, number)
    #   @param arch [Integer]
    #   @param number [Integer]
    #   @return [String, nil] syscall name
    #   @example `LowLevel.syscall_resolve_num_arch(Arch::X86_64, 1)`
    # @!method self.rule_add_array(context, action, syscall, comparisons)
    #   @param context [Context]
    #   @param action [Integer]
    #   @param syscall [Integer]
    #   @param comparisons [Array<Array<Integer>>]
    #   @return [Integer] raw return code
    #   @raise [ArgumentError] for malformed comparisons
    #   @example `LowLevel.rule_add_array(context, Action::ALLOW, 1, [])`
    # @!method self.rule_add_exact_array(context, action, syscall, comparisons)
    #   @param context [Context]
    #   @param action [Integer]
    #   @param syscall [Integer]
    #   @param comparisons [Array<Array<Integer>>]
    #   @return [Integer] raw return code
    #   @raise [ArgumentError] for malformed comparisons
    #   @example `LowLevel.rule_add_exact_array(context, Action::ALLOW, 1, [])`
    # @!method self.syscall_priority(context, syscall, priority)
    #   @param context [Context]
    #   @param syscall [Integer]
    #   @param priority [Integer]
    #   @return [Integer] raw return code
    #   @raise [RangeError] outside 0..255
    #   @example `LowLevel.syscall_priority(context, 1, 100)`
    # @!method self.export_pfc(context, fd)
    #   @param context [Context]
    #   @param fd [Integer]
    #   @return [Integer] raw return code
    #   @raise [ClosedFilterError] if released
    #   @example `LowLevel.export_pfc(context, io.fileno)`
    # @!method self.export_bpf(context, fd)
    #   @param context [Context]
    #   @param fd [Integer]
    #   @return [Integer] raw return code
    #   @raise [ClosedFilterError] if released
    #   @example `LowLevel.export_bpf(context, io.fileno)`
    # @!method self.export_bpf_mem(context)
    #   @param context [Context]
    #   @return [Array(Integer, String)] raw return code and BPF
    #   @raise [NotSupportedError] when unavailable
    #   @example `LowLevel.export_bpf_mem(context)`
    # @!method self.precompute(context)
    #   @param context [Context]
    #   @return [Integer] raw return code
    #   @raise [NotSupportedError] when unavailable
    #   @example `LowLevel.precompute(context)`
    # @!method self.load(context)
    #   @param context [Context]
    #   @return [Integer] raw return code
    #   @raise [ClosedFilterError] if released
    #   @example `fork { LowLevel.load(context) }`
    # @!method self.loaded?(context)
    #   @param context [Context]
    #   @return [Boolean]
    #   @raise [ClosedFilterError] if released
    #   @example `LowLevel.loaded?(context)`
    # @!method self.transaction_start(context)
    #   @param context [Context]
    #   @return [Integer] raw return code
    #   @raise [NotSupportedError] when unavailable
    #   @example `LowLevel.transaction_start(context)`
    # @!method self.transaction_commit(context)
    #   @param context [Context]
    #   @return [Integer] raw return code
    #   @raise [NotSupportedError] when unavailable
    #   @example `LowLevel.transaction_commit(context)`
    # @!method self.transaction_reject(context)
    #   @param context [Context]
    #   @return [Integer] zero
    #   @raise [NotSupportedError] when unavailable
    #   @example `LowLevel.transaction_reject(context)`
    # @!method self.notify_fd(context)
    #   @param context [Context]
    #   @return [Integer] listener fd or negative errno
    #   @raise [ClosedFilterError] if released
    #   @example `LowLevel.notify_fd(context)`
    # @!method self.notify_receive(fd)
    #   @param fd [Integer]
    #   @return [Array(Integer, Hash)] raw return code and request
    #   @example `LowLevel.notify_receive(fd)`
    # @!method self.notify_respond(fd, id, value, error, flags)
    #   @param fd [Integer]
    #   @param id [Integer]
    #   @param value [Integer]
    #   @param error [Integer]
    #   @param flags [Integer]
    #   @return [Integer] raw return code
    #   @example `LowLevel.notify_respond(fd, id, 0, 0, 0)`
    # @!method self.notify_id_valid(fd, id)
    #   @param fd [Integer]
    #   @param id [Integer]
    #   @return [Integer] raw return code
    #   @example `LowLevel.notify_id_valid(fd, id)`
    # @!method self.notify_addfd(fd, id, flags, source_fd, newfd, newfd_flags)
    #   @param fd [Integer]
    #   @param id [Integer]
    #   @param flags [Integer]
    #   @param source_fd [Integer]
    #   @param newfd [Integer]
    #   @param newfd_flags [Integer]
    #   @return [Integer] installed fd or negative errno
    #   @raise [NotSupportedError] when unavailable
    #   @example `LowLevel.notify_addfd(fd, id, 0, source.fileno, 0, 0)`
  end
end
