# frozen_string_literal: true

require "open3"
require "rbconfig"
require "shellwords"
require "tempfile"

RSpec.describe "header constants" do
  let(:source_code) do
    <<~'C'
      #include <seccomp.h>
      #include <stdio.h>

      #define PRINT(group, name, value) printf(group " " name " %u\n", (unsigned int)(value))

      int main(void) {
        PRINT("action", "KILL_PROCESS", SCMP_ACT_KILL_PROCESS);
        PRINT("action", "KILL_THREAD", SCMP_ACT_KILL_THREAD);
        PRINT("action", "KILL", SCMP_ACT_KILL);
        PRINT("action", "TRAP", SCMP_ACT_TRAP);
        PRINT("action", "NOTIFY", SCMP_ACT_NOTIFY);
        PRINT("action", "LOG", SCMP_ACT_LOG);
        PRINT("action", "ALLOW", SCMP_ACT_ALLOW);
        PRINT("action_helper", "ERRNO", SCMP_ACT_ERRNO(1));
        PRINT("action_helper", "TRACE", SCMP_ACT_TRACE(42));
      #ifdef SCMP_ACT_TRAPX
        PRINT("action", "TRAPX", SCMP_ACT_TRAPX(0));
      #endif

      #ifdef SCMP_ARCH_NATIVE
        PRINT("arch", "NATIVE", SCMP_ARCH_NATIVE);
      #endif
      #ifdef SCMP_ARCH_X86
        PRINT("arch", "X86", SCMP_ARCH_X86);
      #endif
      #ifdef SCMP_ARCH_X86_64
        PRINT("arch", "X86_64", SCMP_ARCH_X86_64);
      #endif
      #ifdef SCMP_ARCH_X32
        PRINT("arch", "X32", SCMP_ARCH_X32);
      #endif
      #ifdef SCMP_ARCH_ARM
        PRINT("arch", "ARM", SCMP_ARCH_ARM);
      #endif
      #ifdef SCMP_ARCH_AARCH64
        PRINT("arch", "AARCH64", SCMP_ARCH_AARCH64);
      #endif
      #ifdef SCMP_ARCH_LOONGARCH64
        PRINT("arch", "LOONGARCH64", SCMP_ARCH_LOONGARCH64);
      #endif
      #ifdef SCMP_ARCH_M68K
        PRINT("arch", "M68K", SCMP_ARCH_M68K);
      #endif
      #ifdef SCMP_ARCH_MIPS
        PRINT("arch", "MIPS", SCMP_ARCH_MIPS);
      #endif
      #ifdef SCMP_ARCH_MIPS64
        PRINT("arch", "MIPS64", SCMP_ARCH_MIPS64);
      #endif
      #ifdef SCMP_ARCH_MIPS64N32
        PRINT("arch", "MIPS64N32", SCMP_ARCH_MIPS64N32);
      #endif
      #ifdef SCMP_ARCH_MIPSEL
        PRINT("arch", "MIPSEL", SCMP_ARCH_MIPSEL);
      #endif
      #ifdef SCMP_ARCH_MIPSEL64
        PRINT("arch", "MIPSEL64", SCMP_ARCH_MIPSEL64);
      #endif
      #ifdef SCMP_ARCH_MIPSEL64N32
        PRINT("arch", "MIPSEL64N32", SCMP_ARCH_MIPSEL64N32);
      #endif
      #ifdef SCMP_ARCH_PPC
        PRINT("arch", "PPC", SCMP_ARCH_PPC);
      #endif
      #ifdef SCMP_ARCH_PPC64
        PRINT("arch", "PPC64", SCMP_ARCH_PPC64);
      #endif
      #ifdef SCMP_ARCH_PPC64LE
        PRINT("arch", "PPC64LE", SCMP_ARCH_PPC64LE);
      #endif
      #ifdef SCMP_ARCH_S390
        PRINT("arch", "S390", SCMP_ARCH_S390);
      #endif
      #ifdef SCMP_ARCH_S390X
        PRINT("arch", "S390X", SCMP_ARCH_S390X);
      #endif
      #ifdef SCMP_ARCH_PARISC
        PRINT("arch", "PARISC", SCMP_ARCH_PARISC);
      #endif
      #ifdef SCMP_ARCH_PARISC64
        PRINT("arch", "PARISC64", SCMP_ARCH_PARISC64);
      #endif
      #ifdef SCMP_ARCH_RISCV64
        PRINT("arch", "RISCV64", SCMP_ARCH_RISCV64);
      #endif
      #ifdef SCMP_ARCH_SH
        PRINT("arch", "SH", SCMP_ARCH_SH);
      #endif
      #ifdef SCMP_ARCH_SHEB
        PRINT("arch", "SHEB", SCMP_ARCH_SHEB);
      #endif

        PRINT("compare", "NE", SCMP_CMP_NE);
        PRINT("compare", "LT", SCMP_CMP_LT);
        PRINT("compare", "LE", SCMP_CMP_LE);
        PRINT("compare", "EQ", SCMP_CMP_EQ);
        PRINT("compare", "GE", SCMP_CMP_GE);
        PRINT("compare", "GT", SCMP_CMP_GT);
        PRINT("compare", "MASKED_EQ", SCMP_CMP_MASKED_EQ);

        PRINT("attribute", "ACT_DEFAULT", SCMP_FLTATR_ACT_DEFAULT);
        PRINT("attribute", "ACT_BADARCH", SCMP_FLTATR_ACT_BADARCH);
        PRINT("attribute", "CTL_NNP", SCMP_FLTATR_CTL_NNP);
        PRINT("attribute", "CTL_TSYNC", SCMP_FLTATR_CTL_TSYNC);
        PRINT("attribute", "API_TSKIP", SCMP_FLTATR_API_TSKIP);
        PRINT("attribute", "CTL_LOG", SCMP_FLTATR_CTL_LOG);
        PRINT("attribute", "CTL_SSB", SCMP_FLTATR_CTL_SSB);
        PRINT("attribute", "CTL_OPTIMIZE", SCMP_FLTATR_CTL_OPTIMIZE);
        PRINT("attribute", "API_SYSRAWRC", SCMP_FLTATR_API_SYSRAWRC);
      #if SCMP_VER_MAJOR > 2 || (SCMP_VER_MAJOR == 2 && SCMP_VER_MINOR >= 6)
        PRINT("attribute", "CTL_WAITKILL", SCMP_FLTATR_CTL_WAITKILL);
      #endif
        return 0;
      }
    C
  end

  let(:header_values) do
    Tempfile.create(["seccomp-constants", ".c"]) do |source|
      source.write(source_code)
      source.flush
      executable = "#{source.path}.out"
      command = [*Shellwords.split(RbConfig::CONFIG.fetch("CC")), source.path, "-o", executable]
      _, error, status = Open3.capture3(*command)
      raise "header probe failed: #{error}" unless status.success?

      output, = Open3.capture2(executable)
      output.lines.each_with_object(Hash.new { |hash, key| hash[key] = {} }) do |line, values|
        group, name, value = line.split
        values[group][name] = Integer(value)
      end
    ensure
      File.unlink(executable) if executable && File.exist?(executable)
    end
  end

  it "matches every action macro exposed by the C header" do
    header_values.fetch("action").each do |name, value|
      expect(Seccomp::Action.const_get(name)).to eq(value)
    end
    expect(Seccomp::Action.errno(1)).to eq(header_values.dig("action_helper", "ERRNO"))
    expect(Seccomp::Action.trace(42)).to eq(header_values.dig("action_helper", "TRACE"))
  end

  it "exposes every architecture macro available in the C header" do
    actual = Seccomp::Arch.all.transform_keys { |name| name.to_s.upcase }
    expect(actual).to eq(header_values.fetch("arch"))
  end

  it "matches every comparison and filter attribute enum from the C header" do
    { "compare" => Seccomp::Compare, "attribute" => Seccomp::FilterAttr }.each do |group, mod|
      expected = header_values.fetch(group)
      actual = expected.to_h { |name, _| [name, mod.const_get(name)] }
      expect(actual).to eq(expected)
    end
  end
end
