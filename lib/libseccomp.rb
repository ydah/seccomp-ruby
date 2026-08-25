# frozen_string_literal: true

require_relative "seccomp/version"
require_relative "seccomp/errors"
require "seccomp_ext"
require_relative "seccomp/action"
require_relative "seccomp/arch"
require_relative "seccomp/syscall"
require_relative "seccomp/arg"
require_relative "seccomp/attributes"
require_relative "seccomp/filter"

module Seccomp
  LibraryVersion = Struct.new(:major, :minor, :micro) do
    def to_s
      values.join(".")
    end
  end

  class << self
    def library_version
      LibraryVersion.new(*LowLevel.version)
    end

    def api_level
      LowLevel.api_get
    end

    def api_level=(level)
      Error.check!(LowLevel.api_set(level), call: "seccomp_api_set")
      level
    end

    def supports?(feature)
      LowLevel.supports?(feature)
    end
  end
end
