# frozen_string_literal: true

RSpec.describe "filter transactions" do
  it "rejects changes when the block raises" do
    Seccomp::Filter.open(:kill_process) do |filter|
      unless Seccomp.supports?(:transaction)
        expect { filter.transaction { nil } }.to raise_error(Seccomp::NotSupportedError)
        next
      end

      expect do
        filter.transaction do
          filter.allow(:write)
          raise "rollback"
        end
      end.to raise_error("rollback")
      expect(filter.to_pfc).not_to include("syscall \"write\"")
    end
  end

  it "rejects nested transactions" do
    skip "transaction API unavailable" unless Seccomp.supports?(:transaction)

    Seccomp::Filter.open(:allow) do |filter|
      expect { filter.transaction { filter.transaction { nil } } }.to raise_error(ArgumentError)
    end
  end

  it "preserves a block error when the filter is closed" do
    skip "transaction API unavailable" unless Seccomp.supports?(:transaction)

    filter = Seccomp::Filter.new(:allow)
    expect do
      filter.transaction do
        filter.close
        raise "original error"
      end
    end.to raise_error("original error")
  end

  it "rejects merges while a transaction is active" do
    skip "transaction API unavailable" unless Seccomp.supports?(:transaction)

    destination = Seccomp::Filter.new(:allow)
    source = Seccomp::Filter.new(:allow)
    source.add_arch(:x86).remove_arch(:native)
    destination.transaction do
      expect { destination.merge!(source) }.to raise_error(Seccomp::InvalidArgumentError)
    end
    expect(source).not_to be_closed
  ensure
    destination&.close
    source&.close
  end
end
