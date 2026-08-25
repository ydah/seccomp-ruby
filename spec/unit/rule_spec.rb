# frozen_string_literal: true

require "tempfile"

RSpec.describe "filter rules and exports" do
  it "exports rules and masked comparisons to PFC" do
    Seccomp::Filter.open(:kill_process) do |filter|
      filter.allow(:write, filter.arg(0).masked_eq(mask: 0xFF, value: 1)).priority(:write, 100)
      pfc = filter.to_pfc

      expect(pfc).to include("filter for syscall \"write\"")
      expect(pfc).to include("$a0.lo32 & 0x000000ff == 1")
      expect(pfc).to match(/priority: \d+/)
    end
  end

  it "exports BPF on an 8-byte sock_filter boundary" do
    Seccomp::Filter.open(:allow) do |filter|
      expect(filter.to_bpf.bytesize).to be_positive
      expect(filter.to_bpf.bytesize.modulo(8)).to be_zero
    end
  end

  it "exports in-memory BPF while another thread compacts the heap" do
    skip "in-memory BPF export unavailable" unless Seccomp.supports?(:bpf_mem)

    Seccomp::Filter.open(:allow) do |filter|
      running = true
      collector = Thread.new { GC.compact while running }
      10.times { expect(filter.to_bpf.bytesize).to be_positive }
    ensure
      running = false
      collector&.join
    end
  end

  it "does not deadlock when PFC output exceeds a pipe buffer" do
    Seccomp::Filter.open(:kill_process) do |filter|
      1_500.times { |value| filter.allow(:write, filter.arg(0).eq(value)) }
      expect(filter.to_pfc.bytesize).to be > 65_536
    end
  end

  it "writes exports to IO objects" do
    Tempfile.create("seccomp-export") do |file|
      Seccomp::Filter.open(:allow) { |filter| expect(filter.export_bpf(file)).to be_nil }
      expect(file.size).to be_positive
    end
  end

  it "rejects non-comparison rule arguments" do
    Seccomp::Filter.open(:allow) do |filter|
      expect { filter.add_rule(:allow, :write, :invalid) }.to raise_error(TypeError)
    end
  end

  it "precomputes when supported by the linked library" do
    Seccomp::Filter.open(:allow) do |filter|
      if Seccomp.supports?(:precompute)
        expect(filter.precompute).to equal(filter)
      else
        expect { filter.precompute }.to raise_error(Seccomp::NotSupportedError)
      end
    end
  end
end
