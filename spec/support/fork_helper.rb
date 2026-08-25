# frozen_string_literal: true

require "timeout"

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
    Timeout.timeout(timeout, Timeout::Error, "sandbox exceeded #{timeout} seconds") do
      payload = reader.read
      _, status = Process.waitpid2(pid)
      return [payload, status]
    end
  rescue Timeout::Error
    begin
      Process.kill("KILL", pid)
    rescue Errno::ESRCH
      nil
    end
    begin
      Process.waitpid(pid)
    rescue Errno::ECHILD
      nil
    end
    raise
  ensure
    reader.close unless reader.closed?
  end
end
