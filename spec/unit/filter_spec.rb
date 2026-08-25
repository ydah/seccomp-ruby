# frozen_string_literal: true

RSpec.describe Seccomp::Filter do
  it "closes idempotently and rejects later operations" do
    filter = described_class.new(:allow)
    expect(filter.close).to be_nil
    expect(filter.close).to be_nil
    expect(filter).to be_closed
    expect { filter.reset }.to raise_error(Seccomp::ClosedFilterError)
  end

  it "closes filters opened with a block" do
    filter = nil
    result = described_class.open(:allow) do |opened|
      filter = opened
      :result
    end

    expect(result).to eq(:result)
    expect(filter).to be_closed
  end

  it "gets and sets supported attributes" do
    described_class.open(:allow) do |filter|
      filter.no_new_privs = false
      filter.optimize = 2

      expect(filter).not_to be_no_new_privs
      expect(filter.optimize).to eq(2)
      expect(filter.default_action).to eq(Seccomp::Action::ALLOW)
    end
  end

  it "adds, removes, and lists architectures" do
    described_class.open(:allow) do |filter|
      arch = :x86
      filter.add_arch(arch)
      expect(filter).to be_arch(arch)
      expect(filter.archs).to include(arch)
      filter.remove_arch(arch)
      expect(filter).not_to be_arch(arch)
    end
  end

  it "consumes the source only after a successful merge" do
    destination = described_class.new(:allow)
    source = described_class.new(:allow)
    other_arch = :x86
    source.add_arch(other_arch).remove_arch(:native)

    destination.merge!(source)
    expect(source).to be_closed
  ensure
    destination&.close
    source&.close
  end

  it "keeps the source open after a failed merge" do
    destination = described_class.new(:allow)
    source = described_class.new(:allow)

    expect { destination.merge!(source) }.to raise_error(Seccomp::ExistsError)
    expect(source).not_to be_closed
  ensure
    destination&.close
    source&.close
  end

  it "allows contexts to be reclaimed without double free" do
    100.times { described_class.new(:allow) }
    GC.start
  end
end
