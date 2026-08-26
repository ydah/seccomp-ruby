# frozen_string_literal: true

RSpec.describe Seccomp::Notification do
  let(:data) do
    {
      id: 1, pid: 1, flags: 0, syscall: 1, arch: Seccomp::Arch.native,
      instruction_pointer: 0, args: Array.new(6, 0)
    }
  end

  it "does not coerce errno values" do
    notification = described_class.new(Object.new, data)

    expect { notification.deny("1") }.to raise_error(ArgumentError)
    expect { notification.deny(SystemCallError.new("missing")) }.to raise_error(ArgumentError)
    expect { notification.respond(error: 0.0) }.to raise_error(ArgumentError)
  end

  it "rejects zero as a denial errno" do
    notification = described_class.new(Object.new, data)

    expect { notification.deny(0) }.to raise_error(ArgumentError)
  end

  it "normalizes errno values in direct responses" do
    notifier = instance_double(Seccomp::Notifier)
    notification = described_class.new(notifier, data)

    expect(notifier).to receive(:respond).with(id: 1, val: 0, error: -Errno::EPERM::Errno,
                                               flags: 0)
    notification.respond(error: Errno::EPERM)
  end
end
