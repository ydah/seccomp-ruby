# frozen_string_literal: true

RSpec.describe Seccomp::Notification do
  it "does not coerce errno values" do
    data = {
      id: 1, pid: 1, flags: 0, syscall: 1, arch: Seccomp::Arch.native,
      instruction_pointer: 0, args: Array.new(6, 0)
    }
    notification = described_class.new(Object.new, data)

    expect { notification.deny("1") }.to raise_error(ArgumentError)
  end

  it "rejects zero as a denial errno" do
    data = {
      id: 1, pid: 1, flags: 0, syscall: 1, arch: Seccomp::Arch.native,
      instruction_pointer: 0, args: Array.new(6, 0)
    }
    notification = described_class.new(Object.new, data)

    expect { notification.deny(0) }.to raise_error(ArgumentError)
  end
end
