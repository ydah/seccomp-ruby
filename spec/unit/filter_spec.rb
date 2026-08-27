# frozen_string_literal: true

RSpec.describe Seccomp::Filter do
  it "closes idempotently and rejects later operations" do
    filter = described_class.new(:allow)
    source = described_class.new(:allow)
    context = filter.__send__(:context)
    expect(filter.close).to be_nil
    expect(filter.close).to be_nil
    expect(filter).to be_closed
    expect { filter.reset }.to raise_error(Seccomp::ClosedFilterError)
    expect { filter.precompute }.to raise_error(Seccomp::ClosedFilterError)
    expect { filter.transaction { nil } }.to raise_error(Seccomp::ClosedFilterError)
    operations = {
      reset: [Seccomp::Action::ALLOW],
      merge: [source.__send__(:context)],
      attr_get: [Seccomp::FilterAttr::ACT_DEFAULT],
      attr_set: [Seccomp::FilterAttr::CTL_NNP, 1],
      arch_add: [Seccomp::Arch::X86],
      arch_remove: [Seccomp::Arch::X86],
      arch_exist: [Seccomp::Arch::X86],
      rule_add_array: [Seccomp::Action::ALLOW, 0, []],
      rule_add_exact_array: [Seccomp::Action::ALLOW, 0, []],
      syscall_priority: [0, 1],
      export_pfc: [$stdout.fileno],
      export_bpf: [$stdout.fileno],
      export_bpf_mem: [],
      precompute: [],
      load: [],
      loaded?: [],
      transaction_start: [],
      transaction_commit: [],
      transaction_reject: [],
      notify_fd: []
    }
    operations.each do |operation, arguments|
      expect { Seccomp::LowLevel.public_send(operation, context, *arguments) }
        .to raise_error(Seccomp::ClosedFilterError)
    end
  ensure
    source&.close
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
      expect(filter.default_action).to eq(Seccomp::Action::ALLOW)
      filter.bad_arch_action = :trap
      expect(filter.bad_arch_action).to eq(Seccomp::Action::TRAP)

      {
        no_new_privs: [false, 1],
        tsync: [false, 2],
        tskip: [true, 2],
        log: [false, 3],
        ssb: [false, 4],
        raw_rc: [false, 1],
        wait_killable: [false, 7]
      }.each do |attribute, (value, api_level)|
        next unless Seccomp::Attributes::ATTRIBUTE_NAMES.key?(attribute)
        next if Seccomp.api_level < api_level

        filter.public_send("#{attribute}=", value)
        expect(filter.public_send("#{attribute}?")).to eq(value)
      end

      filter.optimize = 2
      expect(filter.optimize).to eq(2)
    end
  end

  it "rejects false as a reset action instead of treating it as omitted" do
    described_class.open(:allow) do |filter|
      expect { filter.reset(false) }.to raise_error(ArgumentError)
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

  it "preserves destination attributes when source attributes differ" do
    destination = described_class.new(:allow)
    source = described_class.new(:allow)
    source.add_arch(:x86).remove_arch(:native)
    destination.bad_arch_action = :trap

    destination.merge!(source)

    expect(destination.bad_arch_action).to eq(Seccomp::Action::TRAP)
    expect(source).to be_closed
  ensure
    destination&.close
    source&.close
  end

  it "preserves destination attributes when merging a notification source" do
    destination = described_class.new(:allow)
    source = described_class.new(:allow)
    source.add_arch(:x86).remove_arch(:native)
    source.notify(:getppid)
    attributes = {
      Seccomp::FilterAttr::ACT_BADARCH => Seccomp::Action::TRAP,
      Seccomp::FilterAttr::API_TSKIP => 1,
      Seccomp::FilterAttr::CTL_OPTIMIZE => 2,
      Seccomp::FilterAttr::API_SYSRAWRC => 1
    }
    attributes[Seccomp::FilterAttr::CTL_LOG] = 1 if Seccomp.api_level >= 3
    attributes[Seccomp::FilterAttr::CTL_SSB] = 1 if Seccomp.api_level >= 4
    if Seccomp::FilterAttr.const_defined?(:CTL_WAITKILL) && Seccomp.api_level >= 7
      attributes[Seccomp::FilterAttr::CTL_WAITKILL] = 1
    end
    attributes.each { |attribute, value| destination[attribute] = value }

    destination.merge!(source)

    attributes.each { |attribute, value| expect(destination[attribute]).to eq(value) }
    expect(source).to be_closed
  ensure
    destination&.close
    source&.close
  end

  it "restores notification source attributes after a failed merge" do
    destination = described_class.new(:allow)
    source = described_class.new(:allow)
    source.notify(:getppid)
    destination.bad_arch_action = :trap
    source_action = source.bad_arch_action

    expect { destination.merge!(source) }.to raise_error(Seccomp::ExistsError)
    expect(source.bad_arch_action).to eq(source_action)
  ensure
    destination&.close
    source&.close
  end

  it "rejects a non-filter merge source" do
    described_class.open(:allow) do |filter|
      expect { filter.merge!(Object.new) }.to raise_error(TypeError)
    end
  end

  it "allows contexts to be reclaimed without double free" do
    100.times { described_class.new(:allow) }
    GC.start
  end

  it "reclaims a native wrapper when initialization validation raises" do
    expect { Seccomp::LowLevel.init(Object.new) }.to raise_error(TypeError)
    GC.start
  end
end
