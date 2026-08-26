# frozen_string_literal: true

RSpec.describe Seccomp::Action do
  it "resolves named and parameterized actions" do
    expect(described_class.resolve(:allow)).to eq(described_class::ALLOW)
    expect(described_class.resolve([:errno, Errno::EPERM])).to eq(described_class.errno(1))
    expect(described_class.describe(described_class.errno(1))).to eq("SCMP_ACT_ERRNO(1)")
  end

  it "validates action data" do
    expect { described_class.errno(0) }.to raise_error(ArgumentError)
    expect { described_class.errno(65_536) }.to raise_error(ArgumentError)
    expect { described_class.errno(1.5) }.to raise_error(ArgumentError)
    expect { described_class.errno(SystemCallError.new("missing")) }.to raise_error(ArgumentError)
    expect { described_class.errno(Class.new(SystemCallError)) }.to raise_error(ArgumentError)
    expect { described_class.trace(65_536) }.to raise_error(ArgumentError)
    expect { described_class.trace("1") }.to raise_error(ArgumentError)
    expect { described_class.resolve(false) }.to raise_error(ArgumentError)
    expect { described_class.resolve(%i[errno eperm extra]) }.to raise_error(ArgumentError)
    expect { described_class.resolve(:missing) }.to raise_error(ArgumentError)
  end

  it "supports parameterized traps when provided by the C header" do
    action = described_class::TRAP | 7
    if Seccomp.supports?(:trapx)
      expect(described_class.trap(7)).to eq(described_class::TRAP | 7)
      expect(described_class.resolve(action)).to eq(action)
    else
      expect { described_class.trap(7) }.to raise_error(Seccomp::NotSupportedError)
      expect { described_class.resolve(action) }.to raise_error(Seccomp::NotSupportedError)
    end
  end
end
