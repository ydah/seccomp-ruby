# frozen_string_literal: true

RSpec.describe Seccomp::Notifier do
  it "validates the descriptor before allocating a request" do
    expect { Seccomp::LowLevel.notify_receive(Object.new) }.to raise_error(TypeError)
  end

  it "rejects operations after its filter is closed" do
    reader, writer = IO.pipe
    filter = Seccomp::Filter.new(:allow)
    notifier = described_class.new(filter, reader.fileno)
    filter.close

    expect { notifier.receive(timeout: 0) }.to raise_error(Seccomp::ClosedFilterError)
  ensure
    reader&.close
    writer&.close
    filter&.close
  end
end
