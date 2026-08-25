# frozen_string_literal: true

require "fiddle"

RSpec.describe "thread synchronization", :live do
  include ForkHelper

  it "applies the filter to an existing thread" do
    payload, status = in_sandbox do
      requests = Queue.new
      results = Queue.new
      function = Fiddle::Function.new(Fiddle::Handle::DEFAULT["syscall"],
                                      [Fiddle::TYPE_LONG], Fiddle::TYPE_LONG)
      thread = Thread.new do
        requests.pop
        results << [function.call(Seccomp::Syscall.number(:getppid)), Fiddle.last_error]
      end
      filter = Seccomp::Filter.new(:allow)
      filter.tsync = true
      filter.deny(:getppid, errno: Errno::EPERM)
      filter.load!
      requests << true
      result = results.pop
      thread.join
      result
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, [-1, Errno::EPERM::Errno]])
  end
end
