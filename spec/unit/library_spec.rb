# frozen_string_literal: true

RSpec.describe Seccomp do
  it "reports the linked library version and API level" do
    expect(described_class.library_version.to_s).to match(/\A\d+\.\d+\.\d+\z/)
    expect(described_class.api_level).to be_positive
  end

  it "reports compile-time feature support" do
    expect(described_class.supports?(:notify)).to be(true)
    expect(described_class.supports?(:not_a_feature)).to be(false)
  end
end
