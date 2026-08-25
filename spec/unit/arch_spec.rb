# frozen_string_literal: true

RSpec.describe Seccomp::Arch do
  it "defines architecture tokens from the linked C header" do
    described_class.all.each do |name, token|
      next if name == :native

      expect(Seccomp::LowLevel.arch_resolve_name(name.to_s)).to eq(token)
    end
  end

  it "resolves the native architecture" do
    expect(described_class.resolve(described_class.name(described_class.native))).to(
      eq(described_class.native)
    )
  end

  it "rejects values that are not architecture names or tokens" do
    expect { described_class.resolve(nil) }.to raise_error(ArgumentError)
  end
end

RSpec.describe Seccomp::Syscall do
  it "resolves syscall names in both directions" do
    number = described_class.number(:write)
    expect(described_class.name(number)).to eq("write")
  end

  it "rejects unknown names" do
    expect { described_class.number(:definitely_not_a_syscall) }.to(
      raise_error(Seccomp::UnknownSyscallError)
    )
  end

  it "does not truncate syscall numbers" do
    expect { described_class.name(1.5) }.to raise_error(ArgumentError)
  end
end
