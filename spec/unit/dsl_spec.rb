# frozen_string_literal: true

RSpec.describe "high-level DSL" do
  it "supports instance-eval blocks and multiple allow syscalls" do
    filter = Seccomp.filter(default: :kill_process) do
      no_new_privs true
      allow :read, :write, :close
    end

    expect(filter).to be_no_new_privs
    expect(filter.to_pfc).to include("\"read\"", "\"write\"", "\"close\"")
  ensure
    filter&.close
  end

  it "supports block arguments" do
    filter = Seccomp.filter(default: :allow) { |configured| configured.no_new_privs = false }
    expect(filter).not_to be_no_new_privs
  ensure
    filter&.close
  end
end
