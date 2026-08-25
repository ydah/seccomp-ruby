# frozen_string_literal: true

RSpec.describe Seccomp::Error do
  it "maps every documented libseccomp errno to a specific exception" do
    described_class::ERRORS.each do |errno, class_name|
      expect { described_class.check!(-errno, call: "test") }.to(
        raise_error(Seccomp.const_get(class_name))
      )
    end
  end

  it "preserves the errno and C call in errors" do
    described_class.check!(-Errno::EINVAL::Errno, call: "seccomp_test", hint: "bad input")
  rescue Seccomp::InvalidArgumentError => e
    expect(e.errno).to eq(Errno::EINVAL::Errno)
    expect(e.call).to eq("seccomp_test")
    expect(e.message).to include("EINVAL", "bad input")
  end
end
