# frozen_string_literal: true

RSpec.describe Seccomp::ArgCmp do
  include Seccomp::Arg::DSL

  it "builds comparisons with the DSL" do
    expect((arg(0) == 2).to_a).to eq([0, Seccomp::Compare::EQ, 2, 0])
    expect(arg(1).masked_eq(mask: 0o777, value: 0o755).to_a).to(
      eq([1, Seccomp::Compare::MASKED_EQ, 0o777, 0o755])
    )
  end

  it "masks 32-bit comparison data" do
    comparison = arg(0).eq(0x1_0000_0001, width: 32)
    expect(comparison.datum_a).to eq(1)
  end

  it "rejects invalid arguments and data" do
    expect { arg(6) }.to raise_error(ArgumentError)
    expect { arg(1.5) }.to raise_error(ArgumentError)
    expect { arg(0).eq(-1) }.to raise_error(ArgumentError)
    expect { arg(0).eq(1.5) }.to raise_error(ArgumentError)
    expect { Seccomp::ArgCmp.new(arg: 0, op: nil, datum_a: 1) }.to raise_error(ArgumentError)
    expect { arg(0).masked_eq(1, 2) }.to raise_error(ArgumentError)
  end
end
