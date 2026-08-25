# frozen_string_literal: true

require_relative "seccomp/version"
require_relative "seccomp/errors"
require_relative "seccomp/low_level"
require "seccomp_ext"
require_relative "seccomp/action"
require_relative "seccomp/arch"
require_relative "seccomp/syscall"
require_relative "seccomp/arg"
require_relative "seccomp/attributes"
require_relative "seccomp/dsl"
require_relative "seccomp/filter"
require_relative "seccomp/notification"
require_relative "seccomp/notifier"

## Native bindings and Ruby-friendly APIs for libseccomp.
module Seccomp
  FEATURE_API_LEVELS = { notify: 5, notify_addfd: 5, wait_killable: 7 }.freeze
  private_constant :FEATURE_API_LEVELS

  ## Semantic version of the linked libseccomp library.
  LibraryVersion = Struct.new(:major, :minor, :micro) do
    # @return [String] dotted version string
    # @example `Seccomp.library_version.to_s #=> "2.6.1"`
    def to_s
      values.join(".")
    end
  end

  class << self
    # @return [LibraryVersion] linked library version
    # @example `Seccomp.library_version.major`
    def library_version
      LibraryVersion.new(*LowLevel.version)
    end

    # @return [Integer] runtime libseccomp API level
    # @example `Seccomp.api_level #=> 6`
    def api_level
      LowLevel.api_get
    end

    # @param level [Integer] process-global API level
    # @return [Integer] assigned level
    # @raise [Error] if libseccomp rejects the level
    # @example `Seccomp.api_level = 6`
    def api_level=(level)
      Error.check!(LowLevel.api_set(level), call: "seccomp_api_set")
      level
    end

    # @param feature [Symbol] feature name
    # @return [Boolean] whether the linked build provides it
    # @example `Seccomp.supports?(:transaction)`
    def supports?(feature)
      required = FEATURE_API_LEVELS[feature]
      LowLevel.supports?(feature) && (!required || api_level >= required)
    end

    # @param default [Symbol, Integer] default action
    # @yield [Filter] configured filter for arity-one blocks
    # @return [Filter] configured filter
    # @raise [Error] if configuration fails
    # @example `Seccomp.filter(default: :allow) { deny :ptrace }`
    def filter(default: :kill_process, &block)
      filter = Filter.new(default)
      return filter unless block

      block.arity.zero? ? filter.instance_eval(&block) : block.call(filter)
      completed = true
      filter
    ensure
      filter&.close if block && !completed
    end
  end
end
