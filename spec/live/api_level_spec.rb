# frozen_string_literal: true

RSpec.describe "runtime API levels", :live do
  include ForkHelper

  it "rejects unavailable actions, attributes, and features before native calls" do
    payload, status = in_sandbox do
      Seccomp.api_level = 1
      filter = Seccomp::Filter.new(:allow)
      source = Seccomp::Filter.new(:allow)
      source.add_arch(:x86).remove_arch(:native)
      filter.reset(:allow).merge!(source).load!
      checks = [
        -> { Seccomp::Filter.new(:kill_process) },
        -> { filter.tsync = true },
        -> { filter.log = true },
        -> { filter.ssb = true },
        -> { filter.log(:getppid) },
        -> { filter.notify(:getppid) }
      ]
      checks << -> { filter.wait_killable = true } if filter.respond_to?(:wait_killable=)
      rejected = checks.all? do |check|
        check.call
        false
      rescue Seccomp::NotSupportedError
        true
      end
      [filter.loaded?, source.closed?, rejected,
       Seccomp.supports?(:notify), Seccomp.supports?(:notify_addfd)]
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, [true, true, true, false, false]])
  end

  it "rejects combining tsync and notifications below API level 6" do
    skip "runtime API level 6 unavailable" if Seccomp.api_level < 6

    payload, status = in_sandbox do
      Seccomp.api_level = 5
      notify_first = Seccomp::Filter.new(:allow)
      notify_first.notify(:getppid)
      tsync_first = Seccomp::Filter.new(:allow)
      tsync_first.tsync = true
      merge_source = Seccomp::Filter.new(:allow)
      merge_source.notify(:getppid)
      reset_filter = Seccomp::Filter.new(:allow)
      reset_filter.tsync = true
      checks = [
        -> { notify_first.tsync = true },
        -> { tsync_first.notify(:getppid) },
        -> { tsync_first.merge!(merge_source) },
        -> { reset_filter.reset(:notify) }
      ]
      checks.all? do |check|
        check.call
        false
      rescue Seccomp::NotSupportedError
        true
      end
    end

    expect(status).to be_success
    expect(Marshal.load(payload)).to eq([:ok, true])
  end
end
