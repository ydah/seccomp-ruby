# frozen_string_literal: true

require "timeout"
require "io/wait"

module ForkHelper
  def in_sandbox(timeout: 5)
    reader, writer = IO.pipe
    pid = fork do
      Process.setrlimit(:CORE, 0, 0)
      reader.close
      begin
        Marshal.dump([:ok, yield], writer)
        writer.flush
      rescue StandardError => e
        begin
          Marshal.dump([:error, e.class.name, e.message], writer)
          writer.flush
        rescue StandardError
          nil
        end
      ensure
        writer.close unless writer.closed?
      end
      Process.exit!(0)
    end
    writer.close
    wait_for_child(reader, pid, timeout)
  end

  private

  def wait_for_child(reader, pid, timeout)
    unless reader.wait_readable(timeout)
      Process.kill("KILL", pid)
      Process.waitpid(pid)
      raise Timeout::Error, "sandbox exceeded #{timeout} seconds"
    end

    payload = reader.read
    _, status = Process.waitpid2(pid)
    [payload, status]
  ensure
    reader.close unless reader.closed?
  end
end
