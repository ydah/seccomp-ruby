# frozen_string_literal: true

RSpec.describe ForkHelper do
  include described_class

  it "times out the whole child operation" do
    expect { in_sandbox(timeout: 0.05) { sleep 1 } }.to raise_error(Timeout::Error)
  end
end
