# frozen_string_literal: true

module Seccomp
  class Notification
    ATTRIBUTES = %i[id pid flags syscall arch instruction_pointer args].freeze
    attr_reader(*ATTRIBUTES)

    def initialize(notifier, data)
      @notifier = notifier
      ATTRIBUTES.each { |attribute| instance_variable_set("@#{attribute}", data.fetch(attribute)) }
      @args.freeze
    end

    def valid?
      @notifier.id_valid?(id)
    end

    def respond(val: 0, error: 0, flags: 0)
      @notifier.respond(id: id, val: val, error: error, flags: flags)
    end

    def allow(value = 0)
      respond(val: value)
    end

    def deny(errno)
      number = if errno.is_a?(Class) && errno < SystemCallError
                 errno::Errno
               elsif errno.is_a?(SystemCallError)
                 errno.errno
               else
                 Integer(errno)
               end
      respond(error: -number.abs)
    end

    def continue!
      respond(flags: LowLevel::USER_NOTIF_FLAG_CONTINUE)
    end

    def add_fd(io, flags: 0, newfd: 0, newfd_flags: 0)
      @notifier.add_fd(id: id, source_fd: io.fileno, flags: flags,
                       newfd: newfd, newfd_flags: newfd_flags)
    end
  end
end
