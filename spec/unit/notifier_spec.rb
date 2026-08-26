# frozen_string_literal: true

RSpec.describe Seccomp::Notifier do
  it "returns nil when no notification is ready before the timeout" do
    reader, writer = IO.pipe
    filter = instance_double(Seccomp::Filter, closed?: false,
                                              notification_receive_lock: Mutex.new)

    expect(described_class.new(filter, reader.fileno).receive(timeout: 0)).to be_nil
  ensure
    reader&.close
    writer&.close
  end

  it "validates the descriptor before allocating a request" do
    expect { Seccomp::LowLevel.notify_receive(Object.new) }.to raise_error(TypeError)
  end

  it "maps libseccomp's canceled receive result to a notification error" do
    reader, writer = IO.pipe
    filter = instance_double(Seccomp::Filter, closed?: false,
                                              notification_receive_lock: Mutex.new)
    notifier = described_class.new(filter, reader.fileno)
    allow(notifier.instance_variable_get(:@io)).to receive(:wait_readable).and_return(true)
    allow(Seccomp::LowLevel).to receive(:notify_receive)
      .with(reader.fileno).and_return([-Errno::ECANCELED::Errno, nil])

    expect { notifier.receive }.to raise_error(Seccomp::NotificationCanceledError) do |error|
      expect(error.errno).to eq(Errno::ECANCELED::Errno)
      expect(error.call).to eq("seccomp_notify_receive")
    end
  ensure
    reader&.close
    writer&.close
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
